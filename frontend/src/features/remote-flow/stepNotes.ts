import { hostOf } from '../../shared/format';
import type { EventFull } from '../../shared/types';
import { pathOf } from '../events/AuthDetails';

// Raw key: value pairs of each sign-in step, for the open card on its arrow: what was sent and
// what came back. Values are the event's own (masked by the server where they are secrets);
// only parameters the event really carries are listed.

export type NotePair = [key: string, value: string];

export interface StepNote {
  /** "POST /token", "GET claude.ai/api/mcp/auth_callback" */
  title: string;
  sent: NotePair[];
  got: NotePair[];
  status: number | null;
  /** A hop the MCP server can't see (rebuilt from what it did see). */
  ghost: boolean;
}

const record = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};

function queryOf(url: string | undefined): Record<string, string> {
  try {
    return Object.fromEntries(new URL(url ?? '', 'https://this-server.invalid').searchParams);
  } catch {
    return {};
  }
}

/** `keys` in this order, for the ones present. */
function pick(params: Record<string, unknown>, keys: string[]): NotePair[] {
  return keys
    .filter((key) => params[key] !== undefined && params[key] !== null && params[key] !== '')
    .map((key) => [key, typeof params[key] === 'string' ? (params[key] as string) : JSON.stringify(params[key])]);
}

const AUTHORIZE = ['client_id', 'redirect_uri', 'state', 'nonce', 'code_challenge', 'code_challenge_method'];

export function stepNote(full: EventFull): StepNote {
  const req = full.request;
  const res = full.response;
  const query = req.query && Object.keys(req.query).length ? req.query : queryOf(req.url);
  const body = record(req.body);
  const reply = record(res?.body);
  const location = res?.headers?.location;
  const setCookie = res?.headers?.['set-cookie'];
  const note: StepNote = {
    title: `${req.method ?? 'GET'} ${pathOf(req.url)}`,
    sent: [],
    got: [],
    status: res?.status ?? null,
    ghost: !full.observed,
  };
  const cookie = (name: string): NotePair[] =>
    setCookie?.startsWith(`${name}=`) ? [['set-cookie', setCookie.split(';')[0] ?? setCookie]] : [];
  // A redirect: where it sends the browser (location without its query), then the values it carries.
  const redirect = (keys: string[]): NotePair[] =>
    location ? [['location', location.split('?')[0] ?? location], ...pick(queryOf(location), keys)] : [];

  switch (full.step) {
    case 'oauth.authorize':
      note.sent = pick(query, AUTHORIZE);
      note.got = [['body', 'login page']];
      break;
    case 'login.password':
      note.sent = pick(body, ['username', 'password']);
      note.got = [...cookie('lab_session'), ...redirect(['flow'])];
      break;
    case 'google.start':
      // The browser only names its flow; the 302 hands it the server's own Google authorize URL.
      note.sent = pick(query, ['flow']);
      note.got = redirect(AUTHORIZE);
      break;
    case 'google.redirect':
      note.title = `GET ${hostOf(req.url ?? '')}`;
      note.sent = pick(query, AUTHORIZE);
      break;
    case 'google.callback':
      note.sent = pick(query, ['code', 'state']);
      note.got = [...cookie('lab_session'), ...redirect(['flow'])];
      break;
    case 'google.token':
      note.sent = pick(body, ['code', 'client_id', 'client_secret', 'code_verifier']);
      note.got = pick(reply, ['id_token', 'error']);
      break;
    case 'oauth.consent': {
      // The cookie that says who is approving (the header also carries the sign-in form's lab_csrf).
      const session = req.headers.cookie
        ?.split(';')
        .map((c) => c.trim())
        .find((c) => c.startsWith('lab_session='));
      note.sent = [...pick(body, ['decision']), ...(session ? ([['cookie', session]] as NotePair[]) : [])];
      // The redirect to the app's own redirect_uri (claude.ai/api/mcp/auth_callback), with the code.
      note.got = redirect(['code', 'state', 'error']);
      break;
    }
    case 'oauth.callback_redirect':
      note.sent = pick(query, ['code', 'state']);
      break;
    case 'oauth.token':
      note.sent = pick(body, ['code', 'code_verifier']);
      note.got = pick(reply, ['access_token', 'refresh_token', 'error']);
      break;
    case 'mcp.tools/call': {
      const result = record(reply.result);
      const content = Array.isArray(result.content) ? record(result.content[0]) : {};
      const text = String(content.text ?? '').split('\n')[0]?.replace(/:$/, '');
      const challenge = res?.headers?.['www-authenticate'];
      note.title = `POST ${pathOf(req.url)} · tools/call`;
      note.sent = [['Authorization', req.headers.authorization ?? 'none']];
      if (challenge) {
        // "Bearer error=\"invalid_token\", …, resource_metadata=\"…\", scope=\"files:read\""
        const params = Object.fromEntries([...challenge.matchAll(/(\w+)="([^"]*)"/g)].map((m) => [m[1], m[2]]));
        note.got = [['WWW-Authenticate', challenge.split(/\s/, 1)[0] ?? 'Bearer'], ...pick(params, ['error', 'resource_metadata', 'scope'])];
      } else {
        note.got = text ? [['result', text]] : pick(reply, ['error']);
      }
      break;
    }
    case 'chat.prompt': {
      // Your message goes up; Claude's reply is the Connect button, i.e. the authorize URL.
      const url = String(reply.authorize_url ?? '');
      note.title = 'claude.ai · chat';
      note.sent = pick(body, ['message']);
      note.got = url ? [['authorize', url.split('?')[0] ?? url], ...pick(queryOf(url), AUTHORIZE)] : [];
      break;
    }
    case 'chat.answer':
      note.title = 'claude.ai · chat';
      note.got = pick(reply, ['answer']);
      break;
  }
  return note;
}

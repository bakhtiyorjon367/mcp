import { useState, type ReactNode } from 'react';
import { api, errorText } from '../../shared/api';
import { CopyButton } from '../../shared/CopyButton';
import { fmtSeconds } from '../../shared/format';
import { IconCloud, IconDevices, IconTerminal } from '../../shared/icons';
import type { PublicConfig, Settings } from '../../shared/types';
import { setSettings } from '../auth/session';
import './ConnectTab.scss';

// How to add the server to Claude, what the current auth mode means, and (admins) the switches.

const TTL_OPTIONS = [
  { value: 300, label: '5 min' },
  { value: 900, label: '15 min' },
  { value: 3600, label: '1 h' },
];

export function ConnectTab({ config, isAdmin }: { config: PublicConfig; isAdmin: boolean }) {
  const settings = config.settings;
  const [saving, setSaving] = useState<keyof Settings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const command = `claude mcp add --transport http chuncheon ${config.mcp_url}`;
  const lazy = settings.mcp_auth_mode === 'lazy';

  async function update(patch: Partial<Settings>) {
    const key = Object.keys(patch)[0] as keyof Settings;
    setSaving(key);
    setError(null);
    try {
      setSettings(await api<Settings>('/api/settings', { method: 'PUT', body: patch }));
    } catch (err) {
      setError(errorText(err));
    } finally {
      setSaving(null);
    }
  }

  return (
    <div className="connect">
      <section className="connect__url">
        <h4>MCP server URL</h4>
        <div className="connect__url-box">
          <code>{config.mcp_url}</code>
          <CopyButton text={config.mcp_url} label="Copy URL" />
        </div>
      </section>

      <div className="connect__cards">
        <section className="connect__card">
          <h4>
            <IconDevices size={17} /> claude.ai · Claude Desktop · mobile
          </h4>
          <ol>
            <li>
              Settings → Connectors → <strong>Add custom connector</strong>
            </li>
            <li>Paste the URL above and add it.</li>
            <li>It's then also available on your phone — the connector belongs to your Claude account.</li>
          </ol>
          <p className="muted">These requests come from Anthropic's cloud (the right edge), not from your device.</p>
        </section>

        <section className="connect__card">
          <h4>
            <IconTerminal size={17} /> Claude Code
          </h4>
          <div className="connect__cmd">
            <code>{command}</code>
            <CopyButton text={command} compact label="Copy command" />
          </div>
          <p>
            Then run <code>/mcp</code> inside Claude Code to sign in.
          </p>
          <p className="muted">Claude Code connects straight from your machine — watch the bottom edge light up.</p>
        </section>

        <section className="connect__card">
          <h4>
            <IconCloud size={17} /> ChatGPT
          </h4>
          <ol>
            <li>
              Settings → Apps &amp; Connectors → Advanced settings → turn on <strong>Developer mode</strong>.
            </li>
            <li>
              <strong>Create</strong> an app: MCP server URL = the URL above (ending in <code>/mcp</code>),
              authentication <strong>OAuth</strong>.
            </li>
            <li>ChatGPT opens the sign-in page right away, then lists the tools.</li>
          </ol>
          <p className="muted">
            These requests come from OpenAI's cloud — the top box turns into “OpenAI Server” while ChatGPT is talking.
          </p>
        </section>
      </div>

      <section className="connect__mode">
        <h4>
          Sign-in timing: <span className="badge badge--accent">{lazy ? 'Lazy' : 'Always'}</span>
        </h4>
        <p>
          {lazy
            ? 'Lazy: Claude connects without sign-in; the popup appears when it first calls list_files/read_file. (ChatGPT apps set to OAuth sign in when you create them.)'
            : 'Always: sign in when you connect.'}
        </p>
        <p className="muted">
          Client registration:{' '}
          {settings.client_registration === 'cimd_and_dcr'
            ? 'CIMD + DCR — Claude and ChatGPT may use their client-metadata URL as client_id, or register.'
            : 'DCR only — apps must register with POST /register first.'}{' '}
          Access tokens last {fmtSeconds(settings.access_token_ttl)}.
        </p>
      </section>

      {isAdmin && (
        <section className="connect__admin" aria-label="Server settings">
          <h4>
            Server settings <span className="badge">admin</span>
          </h4>
          <Setting label="Sign-in timing">
            <Segmented
              label="Sign-in timing"
              value={settings.mcp_auth_mode}
              busy={saving === 'mcp_auth_mode'}
              options={[
                { value: 'lazy', label: 'Lazy' },
                { value: 'always', label: 'Always' },
              ]}
              onChange={(v) => update({ mcp_auth_mode: v })}
            />
          </Setting>
          <Setting label="Client registration" note="Claude caches discovery metadata for ~5 minutes">
            <Segmented
              label="Client registration"
              value={settings.client_registration}
              busy={saving === 'client_registration'}
              options={[
                { value: 'cimd_and_dcr', label: 'CIMD + DCR' },
                { value: 'dcr_only', label: 'DCR only' },
              ]}
              onChange={(v) => update({ client_registration: v })}
            />
          </Setting>
          <Setting
            label="Access-token lifetime"
            note={
              TTL_OPTIONS.some((o) => o.value === settings.access_token_ttl)
                ? undefined
                : `Currently ${fmtSeconds(settings.access_token_ttl)}`
            }
          >
            <Segmented
              label="Access-token lifetime"
              value={settings.access_token_ttl}
              busy={saving === 'access_token_ttl'}
              options={TTL_OPTIONS}
              onChange={(v) => update({ access_token_ttl: v })}
            />
          </Setting>
          {error && <p className="notice">Couldn't save: {error}</p>}
        </section>
      )}
    </div>
  );
}

function Setting({ label, note, children }: { label: string; note?: string; children: ReactNode }) {
  return (
    <div className="setting">
      <div className="setting__label">
        <span>{label}</span>
        {note && <span className="faint">{note}</span>}
      </div>
      {children}
    </div>
  );
}

function Segmented<T extends string | number>({
  label,
  value,
  options,
  busy,
  onChange,
}: {
  label: string;
  value: T;
  options: { value: T; label: string }[];
  busy: boolean;
  onChange: (value: T) => void;
}) {
  return (
    <div className="seg" role="radiogroup" aria-label={label} aria-busy={busy || undefined}>
      {options.map((option) => (
        <button
          key={String(option.value)}
          type="button"
          role="radio"
          aria-checked={option.value === value}
          disabled={busy}
          onClick={() => option.value !== value && onChange(option.value)}
        >
          {option.label}
        </button>
      ))}
      {busy && <span className="spinner seg__spinner" />}
    </div>
  );
}

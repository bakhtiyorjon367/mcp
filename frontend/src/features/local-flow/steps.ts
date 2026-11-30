// The static "Local MCP (stdio)" walkthrough: Claude Desktop launches a server on your
// computer and relays between it and the model.

export type LocalNodeId = 'anthropic' | 'desktop' | 'local';

export interface StepPayload {
  label: string;
  value: unknown;
}

/** "launch": once, when Claude Desktop starts the server. "question": every time you ask something. */
export type LocalPhase = 'launch' | 'question';

export const PHASE_LABEL: Record<LocalPhase, string> = {
  launch: 'At launch',
  question: 'Your question',
};

export const PHASE_DETAIL: Record<LocalPhase, string> = {
  launch: 'Once, when Claude Desktop starts — before you ask anything',
  question: 'Every time you ask something',
};

export interface LocalStep {
  id: string;
  phase: LocalPhase;
  from: LocalNodeId;
  to: LocalNodeId;
  title: string;
  summary: string;
  notes: string[];
  payloads: StepPayload[];
  /** Hops to animate (a request/reply step travels both ways). */
  hops: { from: LocalNodeId; to: LocalNodeId; label: string }[];
}

export const LOCAL_NODE_NAME: Record<LocalNodeId, string> = {
  anthropic: 'Anthropic',
  desktop: 'Claude Desktop',
  local: 'Local MCP',
};

const META = {
  'io.modelcontextprotocol/protocolVersion': '2026-07-28',
  'io.modelcontextprotocol/clientCapabilities': {},
};

const INPUT_SCHEMA = {
  type: 'object',
  properties: { path: { type: 'string' } },
  required: ['path'],
};

const NOTES_TEXT = '# Notes\n- Ship the MCP lab\n- Buy coffee';

const TOOL_USE = {
  type: 'tool_use',
  id: 'toolu_01A…',
  name: 'read_file',
  input: { path: 'notes.md' },
};

const ASSISTANT_TURN = {
  role: 'assistant',
  stop_reason: 'tool_use',
  content: [{ type: 'text', text: "I'll read your notes." }, TOOL_USE],
};

const TOOLS_FOR_MODEL = [{ name: 'read_file', description: 'Read a note from ~/notes', input_schema: INPUT_SCHEMA }];

const STREAM = [
  'event: content_block_delta',
  'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Your notes have two items: "}}',
  '',
  'event: content_block_delta',
  'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ship the MCP lab, and buy coffee."}}',
  '',
  'event: message_delta',
  'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}',
].join('\n');

export const STEPS: LocalStep[] = [
  {
    id: '0a',
    phase: 'launch',
    from: 'desktop',
    to: 'local',
    title: 'Launch + discover',
    summary: 'When Claude Desktop starts, before you ask anything, it launches the server as a child process and asks what it supports.',
    notes: [
      'This happens once, when the app starts (or when you add the server) — not for each question.',
      'Claude Desktop reads claude_desktop_config.json and runs `python3 notes_server.py` — the server lives as long as the app does.',
      'Messages are newline-delimited JSON-RPC on the child’s stdin and stdout. Nothing touches the network.',
      'Older (≤ 2025-11-25) servers use an `initialize` handshake (plus `notifications/initialized`) instead of `server/discover`.',
    ],
    payloads: [
      {
        label: 'claude_desktop_config.json',
        value: { mcpServers: { notes: { command: 'python3', args: ['/Users/you/notes_server.py'] } } },
      },
      {
        label: 'stdin → server',
        value: {
          jsonrpc: '2.0',
          id: 0,
          method: 'server/discover',
          params: {
            _meta: {
              'io.modelcontextprotocol/protocolVersion': '2026-07-28',
              'io.modelcontextprotocol/clientInfo': { name: 'claude-desktop', version: '…' },
              'io.modelcontextprotocol/clientCapabilities': {},
            },
          },
        },
      },
      {
        label: 'stdout ← server',
        value: {
          jsonrpc: '2.0',
          id: 0,
          result: {
            resultType: 'complete',
            supportedVersions: ['2026-07-28'],
            capabilities: { tools: {} },
            _meta: { 'io.modelcontextprotocol/serverInfo': { name: 'notes', version: '1.0.0' } },
            ttlMs: 3600000,
            cacheScope: 'public',
          },
        },
      },
    ],
    hops: [
      { from: 'desktop', to: 'local', label: 'server/discover' },
      { from: 'local', to: 'desktop', label: 'capabilities' },
    ],
  },
  {
    id: '0b',
    phase: 'launch',
    from: 'desktop',
    to: 'local',
    title: 'tools/list',
    summary: 'Still at launch: Desktop asks which tools the server offers (here a single read_file), so it can tell the model about them later.',
    notes: [
      'Desktop keeps this list; it is what the model will be offered in every conversation.',
      'The model can only ask for a tool it has been told about — that is why the list is fetched before any question.',
      'annotations are hints for the client (readOnlyHint lets Desktop treat the tool as safe); the model mainly sees name, description and schema.',
    ],
    payloads: [
      {
        label: 'stdin → server',
        value: { jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: META } },
      },
      {
        label: 'stdout ← server',
        value: {
          jsonrpc: '2.0',
          id: 1,
          result: {
            resultType: 'complete',
            tools: [
              {
                name: 'read_file',
                description: 'Read a note from ~/notes',
                inputSchema: INPUT_SCHEMA,
                annotations: { readOnlyHint: true, destructiveHint: false },
              },
            ],
          },
        },
      },
    ],
    hops: [
      { from: 'desktop', to: 'local', label: 'tools/list' },
      { from: 'local', to: 'desktop', label: '1 tool' },
    ],
  },
  {
    id: '1',
    phase: 'question',
    from: 'desktop',
    to: 'anthropic',
    title: 'Prompt + tool list',
    summary: 'You ask a question. It goes to the model first, together with the tool list Desktop learned at launch; the MCP server is not involved yet.',
    notes: [
      'Only the model can decide whether a tool is needed, so your question always reaches Anthropic before the server is called.',
      'The Claude apps use an internal API of the same shape as the public Messages API — shown here in Messages-API form.',
      'Anthropic sees tool names, descriptions and schemas, never the server itself.',
    ],
    payloads: [
      {
        label: 'Desktop → Anthropic (conceptual request body)',
        value: {
          model: 'claude-…',
          tools: TOOLS_FOR_MODEL,
          messages: [{ role: 'user', content: 'Summarize my notes.md' }],
        },
      },
    ],
    hops: [{ from: 'desktop', to: 'anthropic', label: 'prompt + tools' }],
  },
  {
    id: '2',
    phase: 'question',
    from: 'anthropic',
    to: 'desktop',
    title: 'tool_use',
    summary: 'The model asks the client to run read_file with these arguments.',
    notes: [
      "The model can't run tools itself — it asks the app to run one and pauses.",
      'stop_reason: "tool_use" means: continue once the client sends back a tool_result.',
    ],
    payloads: [{ label: 'Anthropic → Desktop', value: ASSISTANT_TURN }],
    hops: [{ from: 'anthropic', to: 'desktop', label: 'tool_use' }],
  },
  {
    id: '3',
    phase: 'question',
    from: 'desktop',
    to: 'local',
    title: 'tools/call (stdin)',
    summary: 'After you click “Allow” in Claude Desktop, it sends the call to the server.',
    notes: [
      'Desktop asks for your permission before running the tool (allow once / always).',
      'Desktop turns the model’s tool_use into an MCP tools/call; id 7 is the JSON-RPC id, unrelated to toolu_….',
    ],
    payloads: [
      {
        label: 'stdin → server',
        value: {
          jsonrpc: '2.0',
          id: 7,
          method: 'tools/call',
          params: { name: 'read_file', arguments: { path: 'notes.md' }, _meta: META },
        },
      },
    ],
    hops: [{ from: 'desktop', to: 'local', label: 'tools/call' }],
  },
  {
    id: '4',
    phase: 'question',
    from: 'local',
    to: 'desktop',
    title: 'result (stdout)',
    summary: 'The server reads the file with your user’s permissions and prints the result.',
    notes: [
      'A stdio server runs as you: whatever your user account can read, it can read.',
      'Tool failures come back as a normal result with isError: true, not as a JSON-RPC error.',
    ],
    payloads: [
      {
        label: 'stdout ← server',
        value: {
          jsonrpc: '2.0',
          id: 7,
          result: { resultType: 'complete', content: [{ type: 'text', text: NOTES_TEXT }], isError: false },
        },
      },
    ],
    hops: [{ from: 'local', to: 'desktop', label: 'result' }],
  },
  {
    id: '5',
    phase: 'question',
    from: 'desktop',
    to: 'anthropic',
    title: 'tool_result',
    summary: 'Desktop sends the file contents back to the model as a tool_result.',
    notes: [
      'This is where your file leaves your computer: the model has to read it to answer.',
      'The API is stateless, so Desktop sends the whole conversation again, now ending with the tool_result.',
    ],
    payloads: [
      {
        label: 'Desktop → Anthropic (messages now end with the tool_result)',
        value: {
          model: 'claude-…',
          tools: TOOLS_FOR_MODEL,
          messages: [
            { role: 'user', content: 'Summarize my notes.md' },
            { role: 'assistant', content: ASSISTANT_TURN.content },
            { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'toolu_01A…', content: NOTES_TEXT }] },
          ],
        },
      },
    ],
    hops: [{ from: 'desktop', to: 'anthropic', label: 'tool_result' }],
  },
  {
    id: '6',
    phase: 'question',
    from: 'anthropic',
    to: 'desktop',
    title: 'Final answer (streamed)',
    summary: 'The answer streams back as server-sent events and appears in the chat.',
    notes: [
      'Text arrives in small content_block_delta chunks — that is the “typing” you see.',
      'stop_reason: "end_turn" — no more tools needed.',
    ],
    payloads: [{ label: 'Anthropic → Desktop (server-sent events)', value: STREAM }],
    hops: [{ from: 'anthropic', to: 'desktop', label: 'answer' }],
  },
];

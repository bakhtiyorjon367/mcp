import { useMemo, useState } from 'react';
import { CopyButton } from '../../shared/CopyButton';
import { prettyJson } from '../../shared/format';
import './JsonView.scss';

// Pretty-printed, syntax-colored JSON. Objects/arrays can be folded; big ones deeper than
// two levels start folded (unless expandAll). Plain strings render as a text block.

interface JsonViewProps {
  value: unknown;
  /** Start with everything unfolded. */
  expandAll?: boolean;
  label?: string;
}

export function JsonView({ value, expandAll = false, label }: JsonViewProps) {
  const text = useMemo(() => prettyJson(value), [value]);
  const isText = typeof value === 'string';

  return (
    <div className="json-view">
      {label ? (
        <div className="json-view__head">
          <span className="json-view__label">{label}</span>
          <CopyButton text={text} />
        </div>
      ) : (
        <div className="json-view__float">
          <CopyButton text={text} compact label="Copy JSON" />
        </div>
      )}
      {isText ? (
        <pre className="json-view__code json-view__code--text">{value}</pre>
      ) : (
        <div className="json-view__code">
          <JsonNode value={value} depth={0} expandAll={expandAll} />
        </div>
      )}
    </div>
  );
}

function JsonNode({ value, depth, expandAll }: { value: unknown; depth: number; expandAll: boolean }) {
  if (value === null) return <span className="j-null">null</span>;
  if (value === undefined) return <span className="j-null">undefined</span>;
  switch (typeof value) {
    case 'string':
      return <span className="j-str">{JSON.stringify(value)}</span>;
    case 'number':
      return <span className="j-num">{String(value)}</span>;
    case 'boolean':
      return <span className="j-bool">{String(value)}</span>;
    case 'object':
      return <JsonBranch value={value} depth={depth} expandAll={expandAll} />;
    default:
      return <span>{String(value)}</span>;
  }
}

function JsonBranch({ value, depth, expandAll }: { value: object; depth: number; expandAll: boolean }) {
  const isArray = Array.isArray(value);
  const entries: [string, unknown][] = isArray
    ? (value as unknown[]).map((item, i) => [String(i), item])
    : Object.entries(value);
  const [open, setOpen] = useState(() => expandAll || depth < 2 || JSON.stringify(value).length <= 160);
  const [openMark, closeMark] = isArray ? ['[', ']'] : ['{', '}'];

  if (entries.length === 0) return <span className="j-punct">{openMark + closeMark}</span>;

  const summary = isArray
    ? `${entries.length} item${entries.length === 1 ? '' : 's'}`
    : `${entries.length} key${entries.length === 1 ? '' : 's'}`;

  if (!open) {
    return (
      <button
        type="button"
        className="j-fold"
        onClick={() => setOpen(true)}
        aria-expanded={false}
        aria-label={`Expand (${summary})`}
      >
        <span className="j-caret">▸</span>
        {openMark}
        <span className="j-more">… {summary}</span>
        {closeMark}
      </button>
    );
  }

  return (
    <>
      <button
        type="button"
        className="j-toggle"
        onClick={() => setOpen(false)}
        aria-expanded
        aria-label={`Collapse (${summary})`}
      >
        <span className="j-caret">▾</span>
        {openMark}
      </button>
      <div className="j-children">
        {entries.map(([key, item], i) => (
          <div className="j-line" key={key}>
            {!isArray && (
              <>
                <span className="j-key">{JSON.stringify(key)}</span>
                <span className="j-punct">: </span>
              </>
            )}
            <JsonNode value={item} depth={depth + 1} expandAll={expandAll} />
            {i < entries.length - 1 && <span className="j-punct">,</span>}
          </div>
        ))}
      </div>
      <span className="j-punct">{closeMark}</span>
    </>
  );
}

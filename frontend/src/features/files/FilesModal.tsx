import { useRef, useState, type DragEvent } from 'react';
import {
  api,
  CLIENT_HEADER,
  errorText,
  isApiError,
  networkError,
  parseError,
  signalUnauthorized,
  useApi,
} from '../../shared/api';
import { fmtAgo, fmtBytes, fmtDateTime, fmtNum } from '../../shared/format';
import { useNow } from '../../shared/hooks';
import { IconDownload, IconFile, IconLock, IconPlus, IconTrash } from '../../shared/icons';
import { Modal } from '../../shared/Modal';
import { useStore } from '../../shared/store';
import type { FileInfo, PublicConfig, Quota } from '../../shared/types';
import { sessionStore } from '../auth/session';
import { JsonView } from '../events/JsonView';
import './FilesModal.scss';

// The files list_files / read_file can see. Opened from the HTTPS MCP node.

interface FilesResponse {
  files: FileInfo[];
  quota: Quota;
}

interface PreviewResponse {
  file: FileInfo;
  preview: string;
  truncated: boolean;
}

const FRIENDLY: Record<string, string> = {
  invalid_extension: 'only .txt and .md files can be uploaded.',
  not_utf8: "the file isn't valid UTF-8 text.",
  binary_content: 'that looks like a binary file, not text.',
  empty_file: 'the file is empty.',
  too_large: 'the file is too large.',
  quota_exceeded: 'your storage is full — delete a file first.',
  network_error: 'could not reach the server.',
};

export function FilesModal({ onClose }: { onClose: () => void }) {
  const me = useStore(sessionStore, (s) => s.me);
  const config = useStore(sessionStore, (s) => s.config);

  return (
    <Modal
      title="Files on the MCP server"
      subtitle="What list_files and read_file can see — each user only sees their own files"
      onClose={onClose}
      size="lg"
    >
      {me?.authenticated ? (
        <FilesManager config={config} />
      ) : (
        <div className="empty">
          <IconLock size={22} />
          <strong>Sign in to see and upload files</strong>
          Files belong to your account; Claude reads them after you connect it with the same account.
          <div>
            <a className="btn btn--primary" href="/login?next=/">
              Sign in
            </a>
          </div>
        </div>
      )}
    </Modal>
  );
}

function uploadFile(file: File, onProgress: (fraction: number) => void): Promise<FileInfo> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/files');
    xhr.setRequestHeader('accept', 'application/json');
    xhr.setRequestHeader('x-requested-with', CLIENT_HEADER['x-requested-with']);
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) onProgress(event.loaded / event.total);
    };
    xhr.onload = () => {
      if (xhr.status === 401) signalUnauthorized();
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          resolve((JSON.parse(xhr.responseText) as { file: FileInfo }).file);
        } catch {
          reject(parseError(xhr.status, '', 'Unexpected response from the server'));
        }
      } else {
        reject(parseError(xhr.status, xhr.responseText, xhr.statusText));
      }
    };
    xhr.onerror = () => reject(networkError());
    const form = new FormData();
    form.append('file', file);
    xhr.send(form);
  });
}

function extensionOf(name: string): string {
  const dot = name.lastIndexOf('.');
  return dot > 0 ? name.slice(dot).toLowerCase() : '';
}

function FilesManager({ config }: { config: PublicConfig }) {
  const [refresh, setRefresh] = useState(0);
  const list = useApi<FilesResponse>('/api/files', refresh);
  const [selected, setSelected] = useState<string | null>(null);
  const [upload, setUpload] = useState<{ name: string; progress: number } | null>(null);
  const [problems, setProblems] = useState<string[]>([]);
  const [dragging, setDragging] = useState(false);
  const [confirmId, setConfirmId] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const dragDepth = useRef(0);
  const now = useNow(30_000);

  const allowed = config.allowed_extensions.map((e) => e.toLowerCase());
  const files = list.data?.files ?? [];
  const quota = list.data?.quota;

  function validate(file: File, q: Quota | undefined): string | null {
    if (!allowed.includes(extensionOf(file.name))) {
      return `“${file.name}”: only ${allowed.join(' and ')} files can be uploaded.`;
    }
    if (file.size === 0) return `“${file.name}” is empty.`;
    if (file.size > config.max_upload_bytes) {
      return `“${file.name}” is ${fmtBytes(file.size)} — the limit is ${fmtBytes(config.max_upload_bytes)}.`;
    }
    if (q && q.count >= q.max_count) return `You already have ${q.max_count} files — delete one first.`;
    if (q && q.used_bytes + file.size > q.limit_bytes) {
      return `“${file.name}” doesn't fit: ${fmtBytes(Math.max(0, q.limit_bytes - q.used_bytes))} left.`;
    }
    return null;
  }

  async function handleFiles(picked: File[]) {
    if (picked.length === 0 || upload) return;
    const errors: string[] = [];
    let q = quota;
    for (const file of picked) {
      const problem = validate(file, q);
      if (problem) {
        errors.push(problem);
        continue;
      }
      setUpload({ name: file.name, progress: 0 });
      try {
        const info = await uploadFile(file, (progress) => setUpload({ name: file.name, progress }));
        if (q) q = { ...q, count: q.count + 1, used_bytes: q.used_bytes + info.size };
        setSelected(info.id);
      } catch (err) {
        const e = isApiError(err) ? err : { status: 0, error: 'error', detail: errorText(err) };
        const reason = e.detail && e.detail !== `HTTP ${e.status}` ? e.detail : (FRIENDLY[e.error] ?? e.error);
        errors.push(`“${file.name}”: ${reason}`);
      }
    }
    setUpload(null);
    setProblems(errors);
    setRefresh((n) => n + 1);
  }

  async function remove(id: string) {
    setDeleting(true);
    setDeleteError(null);
    try {
      await api(`/api/files/${encodeURIComponent(id)}`, { method: 'DELETE' });
      setConfirmId(null);
      if (selected === id) setSelected(null);
      setRefresh((n) => n + 1);
    } catch (err) {
      setDeleteError(errorText(err));
    } finally {
      setDeleting(false);
    }
  }

  const dragProps = {
    onDragEnter: (event: DragEvent) => {
      if (!event.dataTransfer.types.includes('Files')) return;
      event.preventDefault();
      dragDepth.current += 1;
      setDragging(true);
    },
    onDragOver: (event: DragEvent) => {
      if (!event.dataTransfer.types.includes('Files')) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = 'copy';
    },
    onDragLeave: () => {
      dragDepth.current = Math.max(0, dragDepth.current - 1);
      if (dragDepth.current === 0) setDragging(false);
    },
    onDrop: (event: DragEvent) => {
      event.preventDefault();
      dragDepth.current = 0;
      setDragging(false);
      void handleFiles(Array.from(event.dataTransfer.files));
    },
  };

  const usedPct = quota ? Math.min(100, (quota.used_bytes / Math.max(1, quota.limit_bytes)) * 100) : 0;

  return (
    <div className={`files${dragging ? ' is-dragging' : ''}`} {...dragProps}>
      <div className="files__top">
        <button
          type="button"
          className="files__add"
          onClick={() => inputRef.current?.click()}
          disabled={Boolean(upload)}
          aria-label="Add a file"
        >
          <IconPlus size={22} />
        </button>
        <div className="files__top-text">
          <strong>Add a text file</strong>
          <span className="muted">
            {allowed.join(', ')} · up to {fmtBytes(config.max_upload_bytes)} · or drop files here
          </span>
        </div>
        <input
          ref={inputRef}
          type="file"
          accept=".txt,.md,text/plain,text/markdown"
          multiple
          hidden
          onChange={(event) => {
            const picked = Array.from(event.target.files ?? []);
            event.target.value = '';
            void handleFiles(picked);
          }}
        />
      </div>

      {quota && (
        <div className="quota">
          <div
            className={`quota__bar${usedPct > 90 ? ' is-full' : ''}`}
            role="progressbar"
            aria-label="Storage used"
            aria-valuemin={0}
            aria-valuemax={quota.limit_bytes}
            aria-valuenow={quota.used_bytes}
          >
            <span style={{ width: `${usedPct}%` }} />
          </div>
          <span className="quota__text">
            {fmtBytes(quota.used_bytes)} of {fmtBytes(quota.limit_bytes)} · {quota.count} / {quota.max_count} files
          </span>
        </div>
      )}

      {upload && (
        <div className="upload" aria-live="polite">
          <span>
            Uploading “{upload.name}” · {Math.round(upload.progress * 100)}%
          </span>
          <div className="upload__bar" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(upload.progress * 100)}>
            <span style={{ width: `${upload.progress * 100}%` }} />
          </div>
        </div>
      )}

      {problems.length > 0 && (
        <div className="notice files__problems" role="alert">
          <ul>
            {problems.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
          <button type="button" className="link-btn" onClick={() => setProblems([])}>
            Dismiss
          </button>
        </div>
      )}

      <div className="files__grid">
        <div className="files__list-wrap">
          {list.loading && !list.data && (
            <p className="muted">
              <span className="spinner" /> Loading files…
            </p>
          )}
          {list.error && <p className="notice">Couldn't load files: {list.error.detail}</p>}
          {list.data && files.length === 0 && (
            <div className="empty">
              <strong>No files yet</strong>
              Upload a .txt or .md file, then ask Claude to list or read it.
            </div>
          )}
          {files.length > 0 && (
            <ul className="files__list">
              {files.map((file) => (
                <li key={file.id} className={selected === file.id ? 'is-selected' : ''}>
                  <button type="button" className="file-row" onClick={() => setSelected(file.id)}>
                    <IconFile size={16} />
                    <span className="file-row__name">{file.name}</span>
                    <span className="file-row__meta">
                      {fmtBytes(file.size)} · {fmtNum(file.chars)} chars · {fmtAgo(file.uploaded_at, now)}
                    </span>
                  </button>
                  {confirmId === file.id ? (
                    <span className="inline-confirm file-row__confirm" role="alert">
                      Delete?
                      <button
                        type="button"
                        className="btn btn--sm btn--danger"
                        disabled={deleting}
                        onClick={() => remove(file.id)}
                      >
                        {deleting ? 'Deleting…' : 'Delete'}
                      </button>
                      <button type="button" className="btn btn--sm" onClick={() => setConfirmId(null)}>
                        Cancel
                      </button>
                    </span>
                  ) : (
                    <button
                      type="button"
                      className="icon-btn icon-btn--sm"
                      aria-label={`Delete ${file.name}`}
                      title="Delete"
                      onClick={() => {
                        setDeleteError(null);
                        setConfirmId(file.id);
                      }}
                    >
                      <IconTrash size={15} />
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
          {deleteError && <p className="error-text">{deleteError}</p>}
        </div>

        <div className="files__preview">
          {selected ? (
            <FilePreview id={selected} />
          ) : (
            <p className="muted files__hint">Select a file to preview it and see what Claude gets.</p>
          )}
        </div>
      </div>

      {dragging && (
        <div className="files__drop" aria-hidden="true">
          Drop to upload
        </div>
      )}
    </div>
  );
}

function FilePreview({ id }: { id: string }) {
  const { data, error, loading } = useApi<PreviewResponse>(`/api/files/${encodeURIComponent(id)}`);
  if (loading && !data) {
    return (
      <p className="muted">
        <span className="spinner" /> Loading preview…
      </p>
    );
  }
  if (error) return <p className="notice">Couldn't load the preview: {error.detail}</p>;
  if (!data) return null;
  const { file } = data;

  return (
    <div className="preview">
      <div className="preview__head">
        <strong>{file.name}</strong>
        <span className="muted">
          {fmtBytes(file.size)} · {fmtNum(file.lines)} lines · {file.content_type} · uploaded {fmtDateTime(file.uploaded_at)}
        </span>
        <a className="btn btn--sm" href={`/api/files/${encodeURIComponent(file.id)}/raw`} target="_blank" rel="noreferrer">
          <IconDownload size={13} /> Raw file
        </a>
      </div>
      <pre className="code-block preview__text">{data.preview}</pre>
      {data.truncated && (
        <p className="faint preview__note">Preview shows the first 4,000 characters — open the raw file for the rest.</p>
      )}
      <div className="preview__claude">
        <h5 className="section-title">What Claude sees</h5>
        <p className="muted">
          Claude finds the file with <code>list_files</code>, then reads it with <code>read_file</code>; the text comes
          back as the tool result.
        </p>
        <JsonView
          label="tools/call · list_files"
          value={{ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'list_files', arguments: {} } }}
          expandAll
        />
        <JsonView
          label="tools/call · read_file"
          value={{
            jsonrpc: '2.0',
            id: 5,
            method: 'tools/call',
            params: { name: 'read_file', arguments: { file: file.name, offset: 0, max_chars: 30000 } },
          }}
          expandAll
        />
      </div>
    </div>
  );
}

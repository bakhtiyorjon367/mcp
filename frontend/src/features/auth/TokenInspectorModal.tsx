import { useId, useState, type FormEvent } from 'react';
import { api, errorText } from '../../shared/api';
import { Modal } from '../../shared/Modal';
import type { TokenInspection } from '../../shared/types';
import { TokenView } from '../events/TokenView';
import './TokenInspectorModal.scss';

// Paste any JWT → POST /api/decode → decoded + verified view.

export function TokenInspectorModal({ onClose }: { onClose: () => void }) {
  const [text, setText] = useState('');
  const [result, setResult] = useState<TokenInspection | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const fieldId = useId();

  async function decode(event: FormEvent) {
    event.preventDefault();
    const token = text.trim().replace(/^Bearer\s+/i, '');
    if (!token) return;
    setBusy(true);
    setError(null);
    try {
      setResult(await api<TokenInspection>('/api/decode', { method: 'POST', body: { token } }));
    } catch (err) {
      setResult(null);
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title="Token inspector" subtitle="Paste a JWT: an access token, an ID token or a session token" onClose={onClose} size="lg">
      <form className="inspector" onSubmit={decode}>
        <label htmlFor={fieldId} className="section-title">
          JWT
        </label>
        <textarea
          id={fieldId}
          rows={5}
          spellCheck={false}
          autoComplete="off"
          autoCapitalize="off"
          placeholder="eyJhbGciOi…"
          value={text}
          onChange={(event) => setText(event.target.value)}
        />
        <div className="inspector__actions">
          <button type="submit" className="btn btn--primary" disabled={busy || !text.trim()}>
            {busy ? 'Decoding…' : 'Decode'}
          </button>
          {result && (
            <button
              type="button"
              className="btn"
              onClick={() => {
                setText('');
                setResult(null);
                setError(null);
              }}
            >
              Clear
            </button>
          )}
        </div>
        <p className="muted inspector__note">
          The signature is checked against this server's JWKS (tokens it issued) or Google's public keys (Google ID
          tokens). Decoding happens on chuncheon.uz — only paste test tokens.
        </p>
      </form>
      {error && <p className="notice inspector__error">{error}</p>}
      {result && (
        <div className="inspector__result">
          <TokenView token={result} />
        </div>
      )}
    </Modal>
  );
}

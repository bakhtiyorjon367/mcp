import { useState, type ChangeEvent, type FormEvent } from 'react';
import { api, errorText, useApi } from '../../shared/api';
import { fmtAgo, fmtDateTime } from '../../shared/format';
import { useNow } from '../../shared/hooks';
import { IconPlus, IconRefresh } from '../../shared/icons';
import type { LabUser, UsersResponse } from '../../shared/types';
import './UsersTab.scss';

// Admins: the list of who may sign in. Nobody gets an account by signing in — not even with Google.

type Draft = { username: string; name: string; email: string; password: string; role: 'user' | 'admin' };
type FormState = { mode: 'add' } | { mode: 'edit'; user: LabUser };

const EMPTY: Draft = { username: '', name: '', email: '', password: '', role: 'user' };

export function UsersTab({ refreshKey }: { refreshKey: unknown }) {
  const { data, error, loading, reload } = useApi<UsersResponse>('/api/users', refreshKey);
  const now = useNow(30_000);
  const [form, setForm] = useState<FormState | null>(null);
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<{ ok: boolean; text: string } | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);

  function open(next: FormState) {
    setForm(next);
    setDraft(
      next.mode === 'add'
        ? EMPTY
        : { username: next.user.username, name: next.user.name, email: next.user.email ?? '', password: '', role: next.user.role },
    );
    setFormError(null);
    setOutcome(null);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!form) return;
    setBusy(true);
    setFormError(null);
    try {
      if (form.mode === 'add') {
        const r = await api<{ user: LabUser }>('/api/users', { method: 'POST', body: draft });
        setOutcome({
          ok: true,
          text: `Added ${r.user.username}. They can sign in with that password now; their first Google sign-in must use ${r.user.email}.`,
        });
      } else {
        const patch: Partial<Draft> = {};
        if (draft.name !== form.user.name) patch.name = draft.name;
        if (draft.email !== (form.user.email ?? '')) patch.email = draft.email;
        if (draft.role !== form.user.role) patch.role = draft.role;
        if (draft.password) patch.password = draft.password;
        const r = await api<{ user: LabUser; google_unlinked: boolean }>(`/api/users/${encodeURIComponent(form.user.id)}`, {
          method: 'PATCH',
          body: patch,
        });
        setOutcome({
          ok: true,
          text:
            `Saved ${r.user.username}.` +
            (r.google_unlinked ? ' The email changed, so Google was unlinked: the next Google sign-in must use the new address.' : ''),
        });
      }
      setForm(null);
      reload();
    } catch (err) {
      setFormError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function remove(user: LabUser) {
    setBusy(true);
    setOutcome(null);
    try {
      const r = await api<{ sessions_ended: number; connections_revoked: number; files_deleted: number }>(
        `/api/users/${encodeURIComponent(user.id)}`,
        { method: 'DELETE' },
      );
      setOutcome({
        ok: true,
        text: `Deleted ${user.username}: ${r.sessions_ended} session(s) ended, ${r.connections_revoked} app connection(s) revoked, ${r.files_deleted} file(s) deleted.`,
      });
      setConfirmDelete(null);
      reload();
    } catch (err) {
      setOutcome({ ok: false, text: `Couldn't delete ${user.username}: ${errorText(err)}` });
    } finally {
      setBusy(false);
    }
  }

  const set = (key: keyof Draft) => (event: ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setDraft({ ...draft, [key]: event.target.value });
  const when = (iso: string | null) => (iso ? <span title={fmtDateTime(iso)}>{fmtAgo(iso, now)}</span> : '—');

  return (
    <div className="users">
      <div className="tab-intro">
        <p>Only these accounts can sign in. Signing in never creates an account — not even with Google.</p>
        <div className="users__actions">
          <button type="button" className="btn btn--sm btn--primary" onClick={() => open({ mode: 'add' })}>
            <IconPlus size={13} /> Add user
          </button>
          <button type="button" className="btn btn--sm" onClick={reload} disabled={loading}>
            <IconRefresh size={13} /> Refresh
          </button>
        </div>
      </div>

      {outcome && <p className={outcome.ok ? 'notice notice--ok' : 'notice'}>{outcome.text}</p>}

      {form && (
        <form className="users__form" onSubmit={submit}>
          <h4>{form.mode === 'add' ? 'Add user' : `Edit ${form.user.username}`}</h4>
          <div className="users__grid">
            <label>
              Login
              <input
                value={draft.username}
                onChange={set('username')}
                required
                disabled={form.mode === 'edit'}
                autoCapitalize="none"
                spellCheck={false}
                placeholder="e.g. jane.doe"
              />
            </label>
            <label>
              Name
              <input value={draft.name} onChange={set('name')} required placeholder="e.g. Jane Doe" />
            </label>
            <label>
              Email
              <input type="email" value={draft.email} onChange={set('email')} required placeholder="name@gmail.com" />
            </label>
            <label>
              {form.mode === 'add' ? 'Password' : 'New password'}
              <input
                type="password"
                value={draft.password}
                onChange={set('password')}
                required={form.mode === 'add'}
                minLength={6}
                autoComplete="new-password"
                placeholder={form.mode === 'add' ? 'at least 6 characters' : 'leave empty to keep'}
              />
            </label>
            <label>
              Role
              <select value={draft.role} onChange={set('role')} disabled={form.mode === 'edit' && form.user.self}>
                <option value="user">user</option>
                <option value="admin">admin</option>
              </select>
            </label>
          </div>
          {form.mode === 'edit' && form.user.google_linked && (
            <p className="muted">Changing the email unlinks Google; the next Google sign-in must use the new address.</p>
          )}
          {formError && <p className="notice">{formError}</p>}
          <div className="users__form-actions">
            <button type="submit" className="btn btn--sm btn--primary" disabled={busy}>
              {busy ? 'Saving…' : form.mode === 'add' ? 'Add user' : 'Save'}
            </button>
            <button type="button" className="btn btn--sm" onClick={() => setForm(null)} disabled={busy}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {error && <p className="notice">Couldn't load users: {error.detail}</p>}
      {loading && !data && (
        <p className="muted">
          <span className="spinner" /> Loading…
        </p>
      )}

      {data && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                {['Login', 'Name', 'Email', 'Role', 'Sign-in', 'Files', 'Added', ''].map((h) => (
                  <th key={h} scope="col">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data.users.map((u) => (
                <tr key={u.id}>
                  <td>
                    <code>{u.username}</code> {u.self && <span className="badge badge--accent">you</span>}
                  </td>
                  <td>{u.name}</td>
                  <td className="mono">{u.email ?? '—'}</td>
                  <td>{u.role === 'admin' ? <span className="badge">admin</span> : 'user'}</td>
                  <td>
                    <span className="users__methods">
                      <span className={`pill ${u.has_password ? 'tone-ok' : 'tone-neutral'}`}>
                        {u.has_password ? 'password' : 'no password'}
                      </span>
                      {u.google_linked ? (
                        <span className="pill tone-google" title={u.google_linked_at ? `Linked ${fmtDateTime(u.google_linked_at)}` : undefined}>
                          Google linked
                        </span>
                      ) : (
                        <span className="faint">Google links on first sign-in</span>
                      )}
                    </span>
                  </td>
                  <td>{u.files}</td>
                  <td>{when(u.created_at)}</td>
                  <td className="users__row-actions">
                    {confirmDelete === u.id ? (
                      <span className="users__confirm">
                        <span>
                          Delete {u.username}
                          {u.files ? ` and ${u.files} file${u.files === 1 ? '' : 's'}` : ''}?
                        </span>
                        <button type="button" className="btn btn--sm btn--danger" disabled={busy} onClick={() => remove(u)}>
                          {busy ? 'Deleting…' : 'Delete'}
                        </button>
                        <button type="button" className="btn btn--sm" disabled={busy} onClick={() => setConfirmDelete(null)}>
                          Cancel
                        </button>
                      </span>
                    ) : (
                      <>
                        {u.editable && (
                          <button type="button" className="btn btn--sm btn--ghost" onClick={() => open({ mode: 'edit', user: u })}>
                            Edit
                          </button>
                        )}
                        {u.deletable && (
                          <button
                            type="button"
                            className="btn btn--sm btn--ghost users__delete"
                            onClick={() => {
                              setOutcome(null);
                              setConfirmDelete(u.id);
                            }}
                          >
                            Delete
                          </button>
                        )}
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {data && data.notes.length > 0 && (
        <ul className="notes users__notes">
          {data.notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

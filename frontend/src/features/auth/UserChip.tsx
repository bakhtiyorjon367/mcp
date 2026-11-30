import { useCallback, useRef, useState } from 'react';
import { useDismiss } from '../../shared/hooks';
import { IconChevronDown, IconLogout, IconUser } from '../../shared/icons';
import { authMethodLabel } from '../../shared/labels';
import { MySessionModal } from './MySessionModal';
import { signOut, type SignedInMe } from './session';
import './UserChip.scss';

// Signed-in user in the header: avatar initial, username, role + auth method, small menu.

export function UserChip({ me }: { me: SignedInMe }) {
  const [open, setOpen] = useState(false);
  const [showSession, setShowSession] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const close = useCallback(() => setOpen(false), []);
  useDismiss(ref, open, close);

  const { user, session } = me;
  const initial = (user.name || user.username).trim().charAt(0).toUpperCase() || '?';
  const method = authMethodLabel(session.auth_method);

  async function handleSignOut() {
    setBusy(true);
    setError(null);
    const problem = await signOut();
    setBusy(false);
    if (problem) setError(problem);
    else setOpen(false);
  }

  return (
    <div className="user-chip" ref={ref}>
      <button
        ref={buttonRef}
        type="button"
        className="user-chip__button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`${user.username}, ${user.role}, signed in with ${method}`}
        onClick={() => setOpen((o) => !o)}
      >
        <span className="user-chip__avatar" aria-hidden="true">
          {initial}
        </span>
        <span className="user-chip__name hide-phone">{user.username}</span>
        <span className="badge hide-phone">{user.role}</span>
        <span className={`badge badge--tone hide-phone ${session.auth_method === 'google' ? 'tone-google' : 'tone-oauth'}`}>
          {method}
        </span>
        <IconChevronDown size={14} />
      </button>

      {open && (
        <div className="user-chip__menu" role="menu" aria-label="Account">
          <div className="user-chip__who">
            <strong>{user.name || user.username}</strong>
            <span className="muted">
              {user.email ?? user.username} · {user.role} · {method}
            </span>
          </div>
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              setOpen(false);
              setShowSession(true);
            }}
          >
            <IconUser size={15} /> My session
          </button>
          <button type="button" role="menuitem" onClick={handleSignOut} disabled={busy}>
            <IconLogout size={15} /> {busy ? 'Signing out…' : 'Sign out'}
          </button>
          {error && <p className="error-text user-chip__error">Sign-out failed: {error}</p>}
        </div>
      )}

      {showSession && (
        <MySessionModal
          onClose={() => {
            setShowSession(false);
            buttonRef.current?.focus();
          }}
        />
      )}
    </div>
  );
}

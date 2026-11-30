import { IconLock } from '../../shared/icons';

/** Shown in tabs that need a signed-in user. */
export function SignInNote({ what }: { what: string }) {
  return (
    <div className="empty">
      <IconLock size={20} />
      <strong>Sign in to {what}</strong>
      <div>
        <a className="btn btn--primary" href="/login?next=/">
          Sign in
        </a>
      </div>
    </div>
  );
}

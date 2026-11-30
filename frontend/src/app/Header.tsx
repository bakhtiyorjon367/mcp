import { useState } from 'react';
import { hostOf } from '../shared/format';
import { IconKey, IconMonitor, IconMoon, IconSun } from '../shared/icons';
import { useStore } from '../shared/store';
import { sessionStore, signedInMe } from '../features/auth/session';
import { TokenInspectorModal } from '../features/auth/TokenInspectorModal';
import { UserChip } from '../features/auth/UserChip';
import { eventsStore, type LiveStatus } from '../features/events/live';
import { cycleTheme, themeStore, type ThemeChoice } from './theme';
import './Header.scss';

const LIVE_LABEL: Record<LiveStatus, string> = {
  live: 'Live',
  connecting: 'Connecting…',
  reconnecting: 'Reconnecting',
  offline: 'Offline',
  'signed-out': 'Signed out',
};

const THEME_ICON = { system: IconMonitor, light: IconSun, dark: IconMoon } as const;
const THEME_NEXT: Record<ThemeChoice, string> = { system: 'light', light: 'dark', dark: 'system' };

export function Header() {
  const me = useStore(sessionStore, (s) => s.me);
  const issuer = useStore(sessionStore, (s) => s.config.issuer);
  const stream = useStore(eventsStore, (s) => s.status);
  const theme = useStore(themeStore, (s) => s.choice);
  const [inspector, setInspector] = useState(false);

  const signedIn = signedInMe(me);
  const live: LiveStatus = signedIn ? stream : me === null ? 'connecting' : stream === 'offline' ? 'offline' : 'signed-out';
  const ThemeIcon = THEME_ICON[theme];

  return (
    <header className="app-header">
      <div className="app-header__brand">
        <svg className="app-header__logo" width="22" height="22" viewBox="0 0 32 32" aria-hidden="true">
          <rect width="32" height="32" rx="7" />
          <path d="M16 8.5 8.5 23h15z" />
          <circle cx="16" cy="8.5" r="3" />
          <circle cx="8.5" cy="23" r="3" />
          <circle cx="23.5" cy="23" r="3" />
        </svg>
        <h1 className="app-header__title">MCP Auth Lab</h1>
        <span className="app-header__host">{hostOf(issuer)}</span>
      </div>

      <div className="app-header__right">
        <span className={`live-dot live-dot--${live}`} role="status" title={`Live updates: ${LIVE_LABEL[live]}`}>
          <span className="live-dot__dot" aria-hidden="true" />
          <span className="live-dot__label">{LIVE_LABEL[live]}</span>
        </span>

        <button
          type="button"
          className="btn btn--ghost app-header__inspector"
          onClick={() => setInspector(true)}
          aria-label="Token inspector"
          title="Token inspector — decode any JWT"
        >
          <IconKey size={16} />
          <span className="hide-phone">Token inspector</span>
        </button>

        <button
          type="button"
          className="icon-btn"
          onClick={cycleTheme}
          aria-label={`Theme: ${theme}. Switch to ${THEME_NEXT[theme]}`}
          title={`Theme: ${theme} (click for ${THEME_NEXT[theme]})`}
        >
          <ThemeIcon size={17} />
        </button>

        {me === null ? (
          <span className="app-header__placeholder" aria-hidden="true" />
        ) : signedIn ? (
          <UserChip me={signedIn} />
        ) : (
          <a className="btn btn--primary" href="/login?next=/">
            Sign in
          </a>
        )}
      </div>

      {inspector && <TokenInspectorModal onClose={() => setInspector(false)} />}
    </header>
  );
}

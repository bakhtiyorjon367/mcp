import { useCallback, useRef, useState } from 'react';
import { useDismiss } from '../../shared/hooks';
import { IconChevronDown } from '../../shared/icons';
import type { SampleVariant } from './sampleFlows';
import './SampleMenu.scss';

// Picks the sample flow to step through with ‹ › under the diagram.

export function SampleMenu({ onOpen, googleEnabled }: { onOpen: (variant: SampleVariant) => void; googleEnabled: boolean }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const close = useCallback(() => setOpen(false), []);
  useDismiss(ref, open, close);

  const pick = (variant: SampleVariant) => {
    setOpen(false);
    onOpen(variant);
  };

  return (
    <div className="sample-menu" ref={ref}>
      <button
        type="button"
        className="btn btn--sm"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        Sample flow <IconChevronDown size={12} />
      </button>
      {open && (
        <div className="sample-menu__list" role="menu">
          <button type="button" role="menuitem" onClick={() => pick('password')}>
            <strong>Password sign-in</strong>
            <span>Chat → 401 → sign-in → Allow → code → token → MCP call</span>
          </button>
          <button type="button" role="menuitem" onClick={() => pick('google')}>
            <strong>Google sign-in</strong>
            <span>Same, but you sign in with Google (OIDC){googleEnabled ? '' : ' — sample only'}</span>
          </button>
        </div>
      )}
    </div>
  );
}

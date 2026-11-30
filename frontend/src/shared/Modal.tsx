import { useEffect, useId, useLayoutEffect, useRef, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { IconX } from './icons';
import './Modal.scss';

interface ModalProps {
  title: ReactNode;
  subtitle?: ReactNode;
  onClose: () => void;
  size?: 'sm' | 'md' | 'lg' | 'xl';
  /** Extra controls rendered in the header, left of the close button. */
  actions?: ReactNode;
  children: ReactNode;
}

/**
 * A modal built on <dialog>.showModal(): the browser traps focus and makes the page inert.
 * Closes on Esc, on a click on the backdrop, or with the × button; focus returns to
 * whatever was focused when it opened.
 */
export function Modal({ title, subtitle, onClose, size = 'md', actions, children }: ModalProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const closeRef = useRef(onClose);
  const pressedBackdrop = useRef(false);

  useLayoutEffect(() => {
    closeRef.current = onClose;
  });

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    const previous = document.activeElement as HTMLElement | SVGElement | null;
    if (!dialog.open) dialog.showModal();
    return () => {
      if (dialog.open) dialog.close();
      if (previous && previous !== document.body && previous.isConnected && typeof previous.focus === 'function') {
        previous.focus({ preventScroll: true });
      }
    };
  }, []);

  return createPortal(
    <dialog
      ref={ref}
      className={`modal modal--${size}`}
      aria-labelledby={titleId}
      onCancel={(event) => {
        event.preventDefault();
        closeRef.current();
      }}
      onClose={() => closeRef.current()}
      onMouseDown={(event) => {
        pressedBackdrop.current = event.target === event.currentTarget;
      }}
      onClick={(event) => {
        if (pressedBackdrop.current && event.target === event.currentTarget) closeRef.current();
        pressedBackdrop.current = false;
      }}
    >
      <div className="modal__panel">
        <header className="modal__header">
          <div className="modal__titles">
            <h2 id={titleId} className="modal__title">
              {title}
            </h2>
            {subtitle && <div className="modal__subtitle">{subtitle}</div>}
          </div>
          {actions}
          <button type="button" className="icon-btn" aria-label="Close" onClick={() => closeRef.current()}>
            <IconX size={18} />
          </button>
        </header>
        <div className="modal__body">{children}</div>
      </div>
    </dialog>,
    document.body,
  );
}

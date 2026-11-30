import { useEffect, useState } from 'react';
import { IconCheck, IconCopy } from './icons';
import './CopyButton.scss';

interface CopyButtonProps {
  text: string | (() => string);
  label?: string;
  compact?: boolean;
  className?: string;
}

export function CopyButton({ text, label = 'Copy', compact = false, className = '' }: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const id = window.setTimeout(() => setCopied(false), 1400);
    return () => window.clearTimeout(id);
  }, [copied]);

  async function copy() {
    const value = typeof text === 'function' ? text() : text;
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      // Older browsers / insecure origins: fall back to a temporary textarea.
      const area = document.createElement('textarea');
      area.value = value;
      area.setAttribute('readonly', '');
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      document.execCommand('copy');
      area.remove();
    }
    setCopied(true);
  }

  return (
    <button
      type="button"
      className={`copy-btn ${compact ? 'copy-btn--compact' : ''} ${className}`}
      onClick={copy}
      aria-label={copied ? 'Copied' : label}
      title={copied ? 'Copied' : label}
    >
      {copied ? <IconCheck size={14} /> : <IconCopy size={14} />}
      {!compact && <span>{copied ? 'Copied' : label}</span>}
    </button>
  );
}

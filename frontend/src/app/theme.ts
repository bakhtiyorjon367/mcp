import { readStored, writeStored } from '../shared/hooks';
import { createStore } from '../shared/store';

// Theme choice: follow the OS ("system") or force light / dark via html[data-theme].

export type ThemeChoice = 'system' | 'light' | 'dark';

const STORAGE_KEY = 'mcp-auth-lab.theme';

function initialChoice(): ThemeChoice {
  const saved = readStored<string>(STORAGE_KEY, 'system');
  return saved === 'light' || saved === 'dark' ? saved : 'system';
}

export const themeStore = createStore<{ choice: ThemeChoice }>({ choice: initialChoice() });

function apply(choice: ThemeChoice) {
  const root = document.documentElement;
  if (choice === 'system') root.removeAttribute('data-theme');
  else root.setAttribute('data-theme', choice);
}

/** Apply the saved theme before the first render. */
export function initTheme() {
  apply(themeStore.get().choice);
}

const NEXT: Record<ThemeChoice, ThemeChoice> = { system: 'light', light: 'dark', dark: 'system' };

export function cycleTheme() {
  const choice = NEXT[themeStore.get().choice];
  themeStore.set({ choice });
  writeStored(STORAGE_KEY, choice);
  apply(choice);
}

export type AppearanceMode = 'light' | 'dark' | 'system';

const STORAGE_KEY = 'recordreport.appearance';

export function normalizeAppearance(mode?: string | null): AppearanceMode {
  if (mode === 'light' || mode === 'dark') return mode;
  return 'system';
}

export function applyTheme(mode?: string | null): AppearanceMode {
  const clean = normalizeAppearance(mode);
  if (typeof document !== 'undefined') {
    if (clean === 'light' || clean === 'dark') {
      document.documentElement.dataset.theme = clean;
    } else {
      delete document.documentElement.dataset.theme;
    }
  }
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(STORAGE_KEY, clean);
    }
  } catch {
    // Ignore storage unavailability in tests/sandboxes.
  }
  return clean;
}

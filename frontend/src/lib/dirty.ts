import { getAPI } from './api';

const dirtyKeys = new Set<string>();

function syncHost() {
  void getAPI().setHasUnsavedChanges?.(dirtyKeys.size > 0);
}

export function setDirtySource(key: string, dirty: boolean): void {
  const had = dirtyKeys.has(key);
  if (dirty && !had) {
    dirtyKeys.add(key);
    syncHost();
  } else if (!dirty && had) {
    dirtyKeys.delete(key);
    syncHost();
  }
}

export function hasDirtyKey(key: string): boolean {
  return dirtyKeys.has(key);
}

export function hasAnyDirty(): boolean {
  return dirtyKeys.size > 0;
}

export function clearDirtyKey(key: string): void {
  setDirtySource(key, false);
}

export function clearAllDirty(): void {
  if (dirtyKeys.size === 0) return;
  dirtyKeys.clear();
  syncHost();
}

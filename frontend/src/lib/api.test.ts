import { describe, expect, it } from 'vitest';
import { errorMessage, getAPI, setTestAPI, statusTagKind, type RecordReportAPI } from './api';

describe('api helpers', () => {
  it('maps protocol and check statuses to tag kinds', () => {
    expect(statusTagKind('ok')).toBe('ok');
    expect(statusTagKind('pass')).toBe('ok');
    expect(statusTagKind('matches')).toBe('ok');
    expect(statusTagKind('mon')).toBe('mon');
    expect(statusTagKind('norua')).toBe('norua');
    expect(statusTagKind('warn')).toBe('warn');
    expect(statusTagKind('pass_with_notes')).toBe('warn');
    expect(statusTagKind('couldnt_check')).toBe('warn');
    expect(statusTagKind('still_updating')).toBe('warn');
    expect(statusTagKind('fail')).toBe('fail');
    expect(statusTagKind('fails')).toBe('fail');
    expect(statusTagKind('inconsistent')).toBe('fail');
    expect(statusTagKind('rev')).toBe('rev');
    expect(statusTagKind('review')).toBe('rev');
    expect(statusTagKind('off')).toBe('off');
  });

  it('extracts readable error messages', () => {
    expect(errorMessage(new Error('DNS timed out'))).toBe('DNS timed out');
    expect(errorMessage('plain error')).toBe('plain error');
    expect(errorMessage(null)).toBe('An unexpected error occurred.');
  });

  it('supports test API injection and reset', () => {
    const stub = { getDashboard: async () => ({}) } as unknown as RecordReportAPI;
    setTestAPI(stub);
    expect(getAPI()).toBe(stub);
    setTestAPI(null);
    expect(getAPI()).not.toBe(stub);
  });
});

describe('CSP and XSS template invariants', () => {
  it('has zero {@html}, innerHTML, iframe, or inline style attributes in frontend sources', () => {
    const files: Record<string, string> = {
      ...import.meta.glob('../../index.html', { query: '?raw', import: 'default', eager: true }),
      ...import.meta.glob('/src/**/*.{svelte,ts}', { query: '?raw', import: 'default', eager: true }),
    };
    const entries = Object.entries(files).filter(([file]) => !file.endsWith('.test.ts'));
    expect(entries.length).toBeGreaterThan(5);
    for (const [file, text] of entries) {
      expect(text, `disallowed {@html} in ${file}`).not.toContain('{@html');
      expect(text, `disallowed innerHTML in ${file}`).not.toContain('innerHTML');
      expect(text, `disallowed <iframe in ${file}`).not.toMatch(/<iframe\b/i);
      expect(text, `disallowed inline style= in ${file}`).not.toMatch(/\sstyle\s*=/i);
    }
  });
});

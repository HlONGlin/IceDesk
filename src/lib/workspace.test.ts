import { expect, it, vi } from 'vitest';
import { keyboardAction } from '../hooks/useKeyboardShortcuts';
import type { ServerProfile, ServerStore } from '../types/models';
import { reorder, visibleProfiles } from './profiles';
import { desktop } from './tauri';
import { getColorMode, themeIds } from './theme';

const { invoke } = vi.hoisted(() => ({ invoke: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke, isTauri: () => true }));

it('evaluates the local 22:00–06:00 schedule and system preference', () => {
  for (const theme of themeIds.filter(theme => theme !== 'OBSIDIAN_BLACK')) {
    expect([5, 6, 21, 22].map(hour => getColorMode(theme, 'AUTO', false, hour))).toEqual(['dark', 'light', 'light', 'dark']);
    expect(getColorMode(theme, 'FOLLOW_SYSTEM', true, 12)).toBe('dark');
    expect(getColorMode(theme, 'DISABLED', true, 22)).toBe('light');
  }
});

it('filters by group, address and protocol, keeping failed tests below measured latency', () => {
  const node = (id: string, name: string, latencyMs: number, groupId: string) => ({ id, name, latencyMs, groupId, address: 'edge.example', protocol: 'VLESS' }) as ServerProfile;
  const first = node('a', 'Edge 10', -1, 'local');
  const store: ServerStore = { servers: [first, node('b', 'Edge 2', 25, 'local'), node('c', 'Other', 10, 'outside')], subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL' };
  expect(visibleProfiles(store, 'local', 'VLESS', 'LATENCY').map(node => node.id)).toEqual(['b', 'a']);
  first.lastLatencyKind = 'udp';
  first.udpLatencyMs = 15;
  expect(visibleProfiles(store, 'local', 'VLESS', 'LATENCY').map(node => node.id)).toEqual(['a', 'b']);
  expect(visibleProfiles(store, '', 'EDGE.EXAMPLE', 'NAME').map(node => node.id)).toEqual(['b', 'a', 'c']);
  expect(reorder(['a', 'b', 'c', 'd'], ['b', 'c'], 'down')).toEqual(['a', 'd', 'b', 'c']);
});

it('keeps profile commands scoped to the table', () => {
  const event = { key: 'd', ctrlKey: true, metaKey: false, altKey: false };
  expect(keyboardAction(event, false)).toBeUndefined();
  expect(keyboardAction(event, true)).toBe('Ctrl+D');
  expect(keyboardAction({ ...event, key: 'v' }, false)).toBe('paste');
  expect(keyboardAction({ ...event, key: 'v', altKey: true }, true)).toBeUndefined();
});

it('uses typed IPC arguments and commits an import only on explicit request', async () => {
  invoke.mockResolvedValueOnce({ token: 'preview' }).mockResolvedValueOnce({ servers: [] });
  const preview = await desktop.parseImport('clipboard', 'ss://example');
  expect(invoke).toHaveBeenCalledTimes(1);
  expect(invoke).toHaveBeenCalledWith('parse_import_preview', { kind: 'clipboard', payload: 'ss://example' });
  await desktop.commitImport({ token: preview.token, importRaw: false }, 'local');
  expect(invoke).toHaveBeenLastCalledWith('commit_import', { request: { token: 'preview', importRaw: false }, targetGroupId: 'local' });
});

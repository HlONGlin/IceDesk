// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import FloatingBallApp from './FloatingBallApp';
import { classifyTraffic } from './state-machine';
import type { FloatingBallState } from './types';

const { invoke, listen, mountedCanvases } = vi.hoisted(() => ({
  invoke: vi.fn(),
  listen: vi.fn(),
  mountedCanvases: [] as Array<{ canvas: HTMLCanvasElement; dispose: ReturnType<typeof vi.fn> }>,
}));

vi.mock('@tauri-apps/api/core', () => ({ invoke }));
vi.mock('@tauri-apps/api/webviewWindow', () => ({
  getCurrentWebviewWindow: () => ({ listen }),
}));
vi.mock('./ring-renderer', () => ({
  readRingPalette: () => ({ downStart: '#0062CC' }),
  DualRingRenderer: class {
    dispose = vi.fn();
    setPalette = vi.fn();
    setTarget = vi.fn();
    resize = vi.fn();
    constructor(canvas: HTMLCanvasElement) {
      mountedCanvases.push({ canvas, dispose: this.dispose });
    }
  },
}));

const initialState: FloatingBallState = {
  running: true, engineName: 'IceCore', activeServerId: 'tokyo', activeServerName: 'Tokyo',
  activeProtocol: 'SS', activeLatencyMs: 42, exitIpInfo: null, exitIpLoading: false,
  systemProxyMode: 'CLEAR', tunEnabled: false, routingMode: 'RULE', selectedGroupId: null,
  groups: [{ id: 'jp', name: 'Japan' }, { id: 'sg', name: 'Singapore' }],
  quickNodes: [{ id: 'tokyo', name: 'Tokyo', protocol: 'SS', latencyMs: 42, groupId: 'jp' }],
  expanded: false, dockedEdge: null, peeking: true, opacity: 0.82, autoHide: true,
  theme: 'MINT_GREEN', nightMode: 'DISABLED', textSize: 'MEDIUM', language: 'en',
};

function mockState(overrides: Partial<FloatingBallState> = {}) {
  let state = { ...initialState, ...overrides };
  invoke.mockImplementation(async (command, args) => {
    if (command === 'floating_ball_set_mode') state = {
      ...state, expanded: args.mode === 'PANEL_OPEN', peeking: args.mode !== 'EDGE_DOCKED',
    };
    if (command === 'floating_ball_set_auto_hide') state = { ...state, autoHide: args.enabled };
    if (command === 'floating_ball_set_opacity') state = { ...state, opacity: args.opacity };
    return state;
  });
}

beforeEach(() => {
  vi.stubGlobal('matchMedia', vi.fn(() => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() })));
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null);
  listen.mockResolvedValue(() => {});
  mockState();
});

afterEach(() => {
  cleanup();
  mountedCanvases.length = 0;
  vi.restoreAllMocks();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

it('keeps low traffic active until five silent seconds have elapsed', () => {
  expect(classifyTraffic(true, 100, 20, 4999)).toBe('ACTIVE');
  expect(classifyTraffic(true, 100, 20, 5000)).toBe('SILENT');
  expect(classifyTraffic(false, 100, 20, 4999)).toBe('DISCONNECTED');
});

it('deduplicates ring targets and palettes and cancels a burst when motion preference changes', async () => {
  const { DualRingRenderer } = await vi.importActual<typeof import('./ring-renderer')>('./ring-renderer');
  const motion = Object.assign(new EventTarget(), { matches: false });
  vi.stubGlobal('matchMedia', () => motion);
  const clearRect = vi.fn();
  const ctx = {
    clearRect, save: vi.fn(), restore: vi.fn(), setTransform: vi.fn(), setLineDash: vi.fn(),
    beginPath: vi.fn(), arc: vi.fn(), stroke: vi.fn(), fill: vi.fn(),
    createLinearGradient: () => ({ addColorStop: vi.fn() }),
  };
  vi.mocked(HTMLCanvasElement.prototype.getContext).mockReturnValue(ctx as unknown as CanvasRenderingContext2D);
  const request = vi.spyOn(window, 'requestAnimationFrame').mockReturnValue(17);
  const cancel = vi.spyOn(window, 'cancelAnimationFrame').mockImplementation(() => {});
  const palette = {
    track: '#ccc', downStart: '#036', downEnd: '#06c', upStart: '#333', upEnd: '#555',
    leadGlow: '#def', accent: '#006',
  };
  const renderer = new DualRingRenderer(document.createElement('canvas'), palette);
  clearRect.mockClear();
  renderer.setPalette({ ...palette });
  renderer.setTarget(0, 0, 'SILENT');
  expect(clearRect).not.toHaveBeenCalled();
  expect(request).not.toHaveBeenCalled();

  renderer.setTarget(8 * 1024 * 1024, 0, 'BURST');
  expect(request).toHaveBeenCalledOnce();
  motion.matches = true;
  motion.dispatchEvent(new Event('change'));
  expect(cancel).toHaveBeenCalledWith(17);
  expect(renderer.isAnimating()).toBe(false);
  renderer.setTarget(8 * 1024 * 1024, 0, 'BURST');
  expect(clearRect).toHaveBeenCalledOnce();
  renderer.dispose();
});

it('only activates hover on the visible ball', async () => {
  render(<FloatingBallApp />);
  const ball = await screen.findByRole('button', { name: 'Expand floating ball' });
  vi.useFakeTimers();
  const root = ball.closest<HTMLElement>('.c4-root');
  fireEvent.pointerOver(ball.parentElement!);
  await act(() => vi.advanceTimersByTimeAsync(60));
  expect(root?.dataset.state).toBe('IDLE_BALL');
  fireEvent.pointerOver(ball);
  await act(() => vi.advanceTimersByTimeAsync(60));
  expect(root?.dataset.state).toBe('HOVER_CAPSULE');
});

it('rebinds the renderer after panel close and returns focus to the ball', async () => {
  const { container } = render(<FloatingBallApp />);
  fireEvent.click(await screen.findByRole('button', { name: 'Expand floating ball' }));
  const collapse = await screen.findByRole('button', { name: 'Collapse floating ball' });
  expect(document.activeElement).toBe(collapse);
  const first = mountedCanvases[0];
  if (!first) throw new Error('Expected a ring renderer for the collapsed ball');
  await waitFor(() => expect(first.dispose).toHaveBeenCalledOnce());
  fireEvent.keyDown(collapse, { key: 'Escape' });
  const ball = await screen.findByRole('button', { name: 'Expand floating ball' });
  expect(document.activeElement).toBe(ball);
  expect(mountedCanvases.at(-1)?.canvas).toBe(container.querySelector('.ring-canvas'));
  expect(mountedCanvases.at(-1)?.canvas).not.toBe(first.canvas);
});

it('returns focus to the crescent when closing a docked panel and skips its ring renderer', async () => {
  mockState({ dockedEdge: 'left', peeking: false, windowMode: 'EDGE_DOCKED' });
  render(<FloatingBallApp />);
  const crescent = await waitFor(() => {
    const button = screen.getByRole('button', { name: 'Expand floating ball' });
    expect(button.classList.contains('c4-crescent')).toBe(true);
    return button;
  });
  const mounts = mountedCanvases.length;
  fireEvent.click(crescent);
  fireEvent.click(await screen.findByRole('button', { name: 'Collapse floating ball' }));
  expect(document.activeElement).toBe(await screen.findByRole('button', { name: 'Expand floating ball' }));
  expect(mountedCanvases).toHaveLength(mounts);
});

it('uses the current group for ping, keeps search through main window changes, and distinguishes empty results', async () => {
  const listeners = new Map<string, (event: { payload: unknown }) => void>();
  listen.mockImplementation(async (topic, callback) => {
    listeners.set(topic, callback);
    return () => listeners.delete(topic);
  });
  render(<FloatingBallApp />);
  fireEvent.click(await screen.findByRole('button', { name: 'Expand floating ball' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Japan' }));
  fireEvent.click(screen.getByRole('button', { name: 'Test latency' }));
  expect(invoke).toHaveBeenCalledWith('floating_ball_ping_nodes', { groupId: 'jp' });
  const search = screen.getByRole<HTMLInputElement>('searchbox');
  fireEvent.change(search, { target: { value: 'Osaka' } });
  act(() => listeners.get('floating://state')?.({
    payload: { ...initialState, expanded: true, selectedGroupId: 'sg' },
  }));
  expect(search.value).toBe('Osaka');
  expect(screen.getByText('No matching servers')).toBeTruthy();
  fireEvent.keyDown(search, { key: 'Escape' });
  expect(search.value).toBe('');
  expect(screen.getByText('No servers in this group')).toBeTruthy();
});

it('updates auto-hide and opacity with the returned backend state', async () => {
  render(<FloatingBallApp />);
  fireEvent.click(await screen.findByRole('button', { name: 'Expand floating ball' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Auto-hide at screen edge' }));
  expect(invoke).toHaveBeenCalledWith('floating_ball_set_auto_hide', { enabled: false });
  await screen.findByRole('button', { name: 'Auto-hide at screen edge', pressed: false });
  fireEvent.click(screen.getByRole('button', { name: 'Idle opacity 82%' }));
  expect(invoke).toHaveBeenCalledWith('floating_ball_set_opacity', { opacity: 1 });
  expect(await screen.findByRole('button', { name: 'Idle opacity 100%' })).toBeTruthy();
});

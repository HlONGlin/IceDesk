// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import FloatingBall, { type FloatingBallState } from './FloatingBall';
import { mapSpeedToRatio } from './floating-ball/ring-renderer';
import { classifyTraffic, exceededDragThreshold } from './floating-ball/state-machine';

const { invoke, listen, startDragging } = vi.hoisted(() => ({
  invoke: vi.fn(),
  listen: vi.fn(),
  startDragging: vi.fn(),
}));
vi.mock('@tauri-apps/api/core', () => ({ invoke }));
vi.mock('@tauri-apps/api/webviewWindow', () => ({
  getCurrentWebviewWindow: () => ({ listen, startDragging }),
}));

const initialState: FloatingBallState = {
  running: true,
  engineName: 'IceCore',
  activeServerId: 'node-1',
  activeServerName: 'Tokyo',
  activeProtocol: 'SS',
  activeLatencyMs: 42,
  exitIpInfo: null,
  exitIpLoading: false,
  systemProxyMode: 'CLEAR',
  tunEnabled: false,
  routingMode: 'RULE',
  selectedGroupId: null,
  groups: [{ id: 'jp', name: 'Japan' }],
  quickNodes: [{ id: 'node-1', name: 'Tokyo', protocol: 'SS', latencyMs: 42, groupId: 'jp' }],
  expanded: false,
  theme: 'MINT_GREEN',
  nightMode: 'ENABLED',
  textSize: 'MEDIUM',
  language: 'en',
  opacity: 0.88,
  autoHide: true,
  dockedEdge: null,
  peeking: true,
  panelAnchor: { horizontal: 'right', vertical: 'down' },
};

const listeners = new Map<string, (event: { payload: unknown }) => void>();

beforeEach(() => {
  vi.stubGlobal('matchMedia', vi.fn(() => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() })));
  startDragging.mockResolvedValue(undefined);
  listen.mockImplementation(async (name, callback) => {
    listeners.set(name, callback);
    return () => listeners.delete(name);
  });
});

afterEach(async () => {
  cleanup();
  await Promise.resolve();
  listeners.clear();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

it('classifies traffic sub-states and log-normalizes speed ratios accurately', () => {
  expect(classifyTraffic(false, 100000, 100000, 0)).toBe('DISCONNECTED');
  expect(classifyTraffic(true, 100, 100, 6000)).toBe('SILENT');
  expect(classifyTraffic(true, 50_000, 10_000, 0)).toBe('ACTIVE');
  expect(classifyTraffic(true, 6 * 1024 * 1024, 0, 0)).toBe('BURST');
  expect(mapSpeedToRatio(0)).toBe(0.04);
  expect(mapSpeedToRatio(25 * 1024 * 1024)).toBe(0.96);
  expect(exceededDragThreshold(100, 100, 103, 102)).toBe(false);
  expect(exceededDragThreshold(100, 100, 105, 100)).toBe(true);
});

it('morphs IDLE_BALL -> HOVER_CAPSULE with 60ms enter / 140ms leave debounce', async () => {
  let state = initialState;
  invoke.mockImplementation(async (command, args) => {
    if (command === 'floating_ball_set_mode') {
      state = { ...state, expanded: args.mode === 'PANEL_OPEN' };
    }
    return state;
  });
  render(<FloatingBall />);
  const ball = await screen.findByRole('button', { name: 'Expand floating ball' });
  const hitZone = ball.parentElement!;
  const root = hitZone.parentElement!;

  vi.useFakeTimers();
  expect(root.dataset.state).toBe('IDLE_BALL');

  fireEvent.pointerOver(hitZone);
  await act(() => vi.advanceTimersByTimeAsync(59));
  expect(root.dataset.state).toBe('IDLE_BALL');
  await act(() => vi.advanceTimersByTimeAsync(1));
  expect(root.dataset.state).toBe('HOVER_CAPSULE');
  // Pure local GPU morph: ZERO OS window resize/move IPC calls on hover!
  expect(invoke).not.toHaveBeenCalledWith('floating_ball_set_mode', { mode: 'HOVER_CAPSULE' });

  fireEvent.pointerOut(hitZone);
  await act(() => vi.advanceTimersByTimeAsync(139));
  expect(root.dataset.state).toBe('HOVER_CAPSULE');
  await act(() => vi.advanceTimersByTimeAsync(1));
  expect(root.dataset.state).toBe('IDLE_BALL');
});

it('opens the 256px Bento panel and applies mode, ping, proxy, TUN, node, and Escape close', async () => {
  let state = initialState;
  invoke.mockImplementation(async (command, args) => {
    if (command === 'floating_ball_set_mode') {
      state = { ...state, expanded: args.mode === 'PANEL_OPEN' };
    }
    if (command === 'floating_ball_set_routing_mode') {
      state = { ...state, routingMode: args.mode };
    }
    if (command === 'floating_ball_toggle_proxy') {
      state = { ...state, systemProxyMode: 'AUTO' };
    }
    if (command === 'floating_ball_toggle_tun') {
      state = { ...state, tunEnabled: true };
    }
    if (command === 'floating_ball_ping_nodes') {
      state = { ...state, activeLatencyMs: 28 };
    }
    return state;
  });

  render(<FloatingBall />);
  const ball = await screen.findByRole('button', { name: 'Expand floating ball' });
  fireEvent.click(ball);

  const globalBtn = await screen.findByRole('button', { name: 'Global' });
  fireEvent.click(globalBtn);
  await waitFor(() => expect(globalBtn.getAttribute('aria-pressed')).toBe('true'));
  expect(invoke).toHaveBeenCalledWith('floating_ball_set_routing_mode', { mode: 'GLOBAL' });

  fireEvent.click(screen.getByRole('button', { name: 'Test latency' }));
  await waitFor(() => expect(invoke).toHaveBeenCalledWith('floating_ball_ping_nodes', undefined));

  const proxy = screen.getByRole('button', { name: 'System proxy' });
  fireEvent.click(proxy);
  await waitFor(() => expect(proxy.getAttribute('aria-pressed')).toBe('true'));

  const tun = screen.getByRole('button', { name: 'TUN' });
  fireEvent.click(tun);
  await waitFor(() => expect(tun.getAttribute('aria-pressed')).toBe('true'));

  fireEvent.click(screen.getByRole('button', { name: /Tokyo/ }));
  expect(invoke).toHaveBeenCalledWith('floating_ball_activate_node', { serverId: 'node-1' });

  fireEvent.keyDown(tun, { key: 'Escape' });
  await waitFor(() => expect(invoke).toHaveBeenCalledWith('floating_ball_set_mode', { mode: 'IDLE_BALL' }));
});

it('starts native Rust drag loop only after crossing 4px threshold and suppresses click', async () => {
  invoke.mockResolvedValue(initialState);
  render(<FloatingBall />);
  const ball = await screen.findByRole('button', { name: 'Expand floating ball' });
  const pointer = (type: string, screenX: number, screenY = 100) => fireEvent(ball, Object.assign(
    new MouseEvent(type, { bubbles: true, button: 0, buttons: 1, screenX, screenY }),
    { isPrimary: true, pointerId: 1 },
  ));

  invoke.mockClear();
  pointer('pointerdown', 100);
  pointer('pointermove', 103);
  expect(invoke).not.toHaveBeenCalledWith('floating_ball_begin_drag');
  expect(startDragging).not.toHaveBeenCalled();

  pointer('pointermove', 110);
  expect(invoke).toHaveBeenCalledWith('floating_ball_begin_drag');
  expect(startDragging).not.toHaveBeenCalled();
  pointer('pointerup', 110);
  fireEvent.click(ball, { detail: 1 });
  expect(invoke).not.toHaveBeenCalledWith('floating_ball_set_mode', { mode: 'PANEL_OPEN' });
});

it('renders the flush ice-crystal crescent when edge docked', async () => {
  invoke.mockResolvedValue({ ...initialState, dockedEdge: 'left', peeking: false, autoHide: true });
  render(<FloatingBall />);
  await waitFor(() => {
    const crescent = screen.getByRole('button', { name: 'Expand floating ball' });
    expect(crescent.classList.contains('c4-crescent')).toBe(true);
    expect(crescent.parentElement?.dataset.state).toBe('EDGE_DOCKED');
    expect(crescent.parentElement?.dataset.docked).toBe('left');
  });
});

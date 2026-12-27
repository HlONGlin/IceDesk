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
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null);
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
  vi.restoreAllMocks();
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

  fireEvent.pointerOver(ball);
  await act(() => vi.advanceTimersByTimeAsync(59));
  expect(root.dataset.state).toBe('IDLE_BALL');
  await act(() => vi.advanceTimersByTimeAsync(1));
  expect(root.dataset.state).toBe('HOVER_CAPSULE');
  // Pure local GPU morph: ZERO OS window resize/move IPC calls on hover!
  expect(invoke).not.toHaveBeenCalledWith('floating_ball_set_mode', { mode: 'HOVER_CAPSULE' });

  fireEvent.pointerOut(ball);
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
  expect(screen.getByText('IceCore')).toBeTruthy();
  act(() => listeners.get('floating://state')?.({ payload: {
    ...state, engineMode: 'HYBRID', activeEngine: 'Hybrid', bridgeActive: true,
    bridgeRole: 'hybrid-compat-pool', bridgeReason: 'Clash overrides',
  } }));
  expect(screen.getByText('Hybrid').parentElement?.title).toContain('Clash overrides');
  expect(screen.getByRole('img', { name: 'Hybrid compatibility pool' })).toBeTruthy();
  fireEvent.click(globalBtn);
  await waitFor(() => expect(globalBtn.getAttribute('aria-pressed')).toBe('true'));
  expect(invoke).toHaveBeenCalledWith('floating_ball_set_routing_mode', { mode: 'GLOBAL' });

  fireEvent.click(screen.getByRole('button', { name: 'Test latency' }));
  await waitFor(() => expect(invoke).toHaveBeenCalledWith('floating_ball_ping_nodes', { groupId: null }));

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
  invoke.mockResolvedValue({ ...initialState, expanded: true });
  fireEvent.click(ball, { detail: 0 });
  expect(invoke).toHaveBeenCalledWith('floating_ball_set_mode', { mode: 'PANEL_OPEN' });
  await screen.findByRole('button', { name: 'Collapse floating ball' });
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

it('shows standalone protection in the collapsed and expanded views when global proxy is off', async () => {
  invoke.mockImplementation(async (command, args) => ({
    ...initialState, running: false, appLockStandalone: true,
    expanded: command === 'floating_ball_set_mode' && args?.mode === 'PANEL_OPEN',
  }));
  render(<FloatingBall />);
  const ball = await screen.findByRole('button', { name: 'Expand floating ball' });
  expect(ball.getAttribute('aria-description')).toBe('App Lock only');
  expect(screen.queryByText('OFF')).toBeNull();
  fireEvent.click(ball);
  expect(await screen.findByText('App Lock only')).toBeTruthy();
  expect(screen.getByRole('button', { name: 'System proxy' }).getAttribute('aria-pressed')).toBe('false');
});

it('looks up exit IP from the Hero card and fetches full group nodes with fallback', async () => {
  invoke.mockImplementation(async (command, args) => {
    if (command === 'floating_ball_set_mode') {
      return { ...initialState, expanded: args?.mode === 'PANEL_OPEN', exitIpInfo: '1.1.1.1 · US' };
    }
    if (command === 'floating_ball_lookup_exit_ip') {
      return { ...initialState, expanded: true, exitIpInfo: '8.8.8.8 · JP' };
    }
    if (command === 'floating_ball_group_nodes') {
      return [{ id: 'osaka-2', name: 'Osaka 02', protocol: 'VLESS', latencyMs: 31, groupId: 'jp' }];
    }
    return { ...initialState, exitIpInfo: '1.1.1.1 · US' };
  });

  render(<FloatingBall />);
  fireEvent.click(await screen.findByRole('button', { name: 'Expand floating ball' }));

  const ipChip = await screen.findByRole('button', { name: '1.1.1.1 · US' });
  fireEvent.click(ipChip);
  await waitFor(() => expect(invoke).toHaveBeenCalledWith('floating_ball_lookup_exit_ip', undefined));
  expect(await screen.findByRole('button', { name: '8.8.8.8 · JP' })).toBeTruthy();

  fireEvent.click(screen.getByRole('button', { name: 'Look up exit IP' }));
  await waitFor(() => expect(invoke).toHaveBeenCalledWith('floating_ball_lookup_exit_ip', undefined));

  fireEvent.click(screen.getByRole('button', { name: 'Japan' }));
  await waitFor(() => expect(invoke).toHaveBeenCalledWith('floating_ball_group_nodes', { groupId: 'jp' }));
  expect(await screen.findByRole('button', { name: /Osaka 02/ })).toBeTruthy();
});

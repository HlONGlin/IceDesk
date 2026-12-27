import { invoke } from '@tauri-apps/api/core';
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow';
import { EyeOff, GitMerge, Globe, Magnet, Minimize2, Monitor, RefreshCw, Search, ShieldCheck, X } from 'lucide-react';
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type MouseEvent as ReactMouseEvent,
  type PointerEvent as ReactPointerEvent,
} from 'react';
import { useTranslation } from 'react-i18next';
import i18n, { errorMessage } from '../../../i18n';
import { enginePresentation } from '../../../lib/runtimePresentation';
import { watchTheme } from '../../../lib/theme';
import type { RoutingMode } from '../../../types/models';
import { DualRingRenderer, readRingPalette } from './ring-renderer';
import {
  classifyTraffic,
  DOCK_PEEK_ENTER_MS,
  exceededDragThreshold,
  formatBallSpeed,
  formatCapsuleSpeed,
  HOVER_ENTER_MS,
  HOVER_LEAVE_MS,
  latencyTone,
  SILENT_DELAY_MS,
  SILENT_THRESHOLD_BYTES,
} from './state-machine';
import type { BallState, BallWindowMode, FloatingBallNode, FloatingBallState, TrafficSubState, TrafficTick } from './types';
import './floating-ball.css';

const SPARK_SAMPLES = 24;
const MODES: readonly RoutingMode[] = ['RULE', 'GLOBAL', 'DIRECT'];
const MODE_KEYS: Record<RoutingMode, string> = { RULE: 'rule', GLOBAL: 'global', DIRECT: 'direct' };

const opacityPresets = [0.6, 0.8, 1];

function windowState(snapshot: FloatingBallState, previous: BallState): BallState {
  if (snapshot.dragging) return 'DRAGGING';
  if (snapshot.expanded) return 'PANEL_OPEN';
  if (snapshot.dockedEdge && snapshot.autoHide && !snapshot.peeking) return 'EDGE_DOCKED';
  return previous === 'HOVER_CAPSULE' ? previous : 'IDLE_BALL';
}

function drawSparkline(canvas: HTMLCanvasElement | null, samples: number[], color: string) {
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const dpr = Math.min(window.devicePixelRatio || 1, 3);
  const w = 224;
  const h = 22;
  if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
  }
  ctx.save();
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  const data = samples.length >= 2 ? samples : [0, 0];
  const peak = Math.max(1024 * 64, ...data);
  const step = w / Math.max(1, data.length - 1);
  ctx.beginPath();
  data.forEach((v, i) => {
    const ratio = Math.min(1, Math.log10(v / 1024 + 1) / Math.log10(peak / 1024 + 1));
    const x = i * step;
    const y = h - 3 - ratio * (h - 6);
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.strokeStyle = color;
  ctx.lineWidth = 1.5;
  ctx.lineJoin = 'round';
  ctx.lineCap = 'round';
  ctx.stroke();

  ctx.lineTo(w, h);
  ctx.lineTo(0, h);
  ctx.closePath();
  const grad = ctx.createLinearGradient(0, 0, 0, h);
  grad.addColorStop(0, color);
  grad.addColorStop(1, 'transparent');
  ctx.globalAlpha = 0.24;
  ctx.fillStyle = grad;
  ctx.fill();
  ctx.restore();
}

export default function FloatingBallApp() {
  const { t } = useTranslation();
  const [data, setData] = useState<FloatingBallState>();
  const [ballState, setBallState] = useState<BallState>('IDLE_BALL');
  const [dockPeek, setDockPeek] = useState(false);
  const [trafficState, setTrafficState] = useState<TrafficSubState>('SILENT');
  const [pending, setPending] = useState<string>();
  const [error, setError] = useState<string>();
  const [rates, setRates] = useState<{ down: number; up: number }>({ down: 0, up: 0 });
  const [groupFilter, setGroupFilter] = useState<string>('ALL');
  const [groupNodes, setGroupNodes] = useState<{ groupId: string; nodes: FloatingBallNode[] } | null>(null);
  const groupNodesReq = useRef(0);
  const [nodeQuery, setNodeQuery] = useState('');

  const rootRef = useRef<HTMLDivElement>(null);
  const [ringCanvas, setRingCanvas] = useState<HTMLCanvasElement | null>(null);
  const sparkCanvasRef = useRef<HTMLCanvasElement>(null);
  const rendererRef = useRef<DualRingRenderer | null>(null);
  const historyRef = useRef<number[]>(new Array(SPARK_SAMPLES).fill(0));
  const silentSinceRef = useRef<number>(Date.now());
  const modeRef = useRef<BallState>('IDLE_BALL');
  const busyRef = useRef(false);
  const modeRequest = useRef(0);
  const snapshotRevision = useRef(0);
  const runningRef = useRef(false);
  const silentTimer = useRef<number | undefined>(undefined);
  const collapseRef = useRef<HTMLButtonElement>(null);
  const expandRef = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef(false);
  const sparkStroke = useRef('#0062CC');

  const hoverEnterTimer = useRef<number | undefined>(undefined);
  const hoverLeaveTimer = useRef<number | undefined>(undefined);
  const dockPeekTimer = useRef<number | undefined>(undefined);
  const dragState = useRef<{
    active: boolean;
    pointerId: number | undefined;
    dragging: boolean;
    startX: number;
    startY: number;
    suppressClick: boolean;
  }>({
    active: false,
    pointerId: undefined,
    dragging: false,
    startX: 0,
    startY: 0,
    suppressClick: false,
  });

  const hasData = Boolean(data);
  const running = Boolean(data?.running);
  modeRef.current = ballState;
  runningRef.current = running;

  const setWindowMode = useCallback((next: BallWindowMode) => {
    const previous = modeRef.current;
    const request = ++modeRequest.current;
    const revision = snapshotRevision.current;
    setError(undefined);
    setBallState(next);
    void invoke<FloatingBallState>('floating_ball_set_mode', { mode: next })
      .then(snapshot => {
        if (request !== modeRequest.current || revision !== snapshotRevision.current) return;
        setData(snapshot);
        setBallState(current => windowState(snapshot, current));
      })
      .catch(err => {
        if (request !== modeRequest.current || revision !== snapshotRevision.current) return;
        setBallState(previous);
        setError(String(err));
      });
  }, []);

  useLayoutEffect(() => {
    if (ballState === 'PANEL_OPEN' && collapseRef.current) {
      returnFocus.current = true;
      collapseRef.current.focus({ preventScroll: true });
    } else if (ballState !== 'DRAGGING' && returnFocus.current && expandRef.current) {
      returnFocus.current = false;
      expandRef.current.focus({ preventScroll: true });
    }
  }, [ballState, hasData]);

  const clearHoverTimers = () => {
    if (hoverEnterTimer.current !== undefined) {
      window.clearTimeout(hoverEnterTimer.current);
      hoverEnterTimer.current = undefined;
    }
    if (hoverLeaveTimer.current !== undefined) {
      window.clearTimeout(hoverLeaveTimer.current);
      hoverLeaveTimer.current = undefined;
    }
    if (dockPeekTimer.current !== undefined) {
      window.clearTimeout(dockPeekTimer.current);
      dockPeekTimer.current = undefined;
    }
  };

  // Subscribe to backend state & traffic
  useEffect(() => {
    let mounted = true;
    const win = getCurrentWebviewWindow();
    const stateSub = win.listen<FloatingBallState>('floating://state', ({ payload }) => {
      if (!mounted) return;
      snapshotRevision.current++;
      setData(payload);
      setBallState(current => windowState(payload, current));
    });
    const trafficSub = win.listen<TrafficTick>('runtime://traffic', ({ payload }) => {
      if (!mounted || !runningRef.current || modeRef.current === 'EDGE_DOCKED' || modeRef.current === 'DRAGGING') return;
      const down = (payload.proxyDown ?? 0) + (payload.directDown ?? 0);
      const up = (payload.proxyUp ?? 0) + (payload.directUp ?? 0);
      if (down + up >= SILENT_THRESHOLD_BYTES) silentSinceRef.current = Date.now();
      const silence = Date.now() - silentSinceRef.current;
      setTrafficState(classifyTraffic(runningRef.current, down, up, silence));
      setRates(previous => previous.down === down && previous.up === up ? previous : { down, up });
      window.clearTimeout(silentTimer.current);
      if (silence < SILENT_DELAY_MS) {
        silentTimer.current = window.setTimeout(() => {
          if (!runningRef.current) return;
          setTrafficState('SILENT');
          setRates(previous => previous.down + previous.up >= SILENT_THRESHOLD_BYTES ? { down: 0, up: 0 } : previous);
        }, SILENT_DELAY_MS - silence);
      }
      historyRef.current = [...historyRef.current.slice(-(SPARK_SAMPLES - 1)), down];
      if (modeRef.current === 'PANEL_OPEN') {
        drawSparkline(sparkCanvasRef.current, historyRef.current, sparkStroke.current);
      }
    });
    const revision = snapshotRevision.current;
    void invoke<FloatingBallState>('floating_ball_state')
      .then(snapshot => {
        if (!mounted || revision !== snapshotRevision.current) return;
        setData(snapshot);
        setBallState(current => windowState(snapshot, current));
      })
      .catch(err => {
        if (mounted && revision === snapshotRevision.current) setError(String(err));
      });
    return () => {
      mounted = false;
      clearHoverTimers();
      window.clearTimeout(silentTimer.current);
      void stateSub.then(u => u()).catch(() => {});
      void trafficSub.then(u => u()).catch(() => {});
    };
  }, []);

  const theme = data?.theme;
  const nightMode = data?.nightMode;
  const textSize = data?.textSize;
  const language = data?.language;
  useLayoutEffect(() => {
    if (!theme || !nightMode || !textSize || !language) return;
    void i18n.changeLanguage(language);
    return watchTheme({ theme, nightMode, textSize, language }, () => {
      if (!rendererRef.current && !(runningRef.current && modeRef.current === 'PANEL_OPEN')) return;
      const palette = readRingPalette(rootRef.current);
      rendererRef.current?.setPalette(palette);
      sparkStroke.current = palette.downStart;
      if (runningRef.current && modeRef.current === 'PANEL_OPEN') {
        drawSparkline(sparkCanvasRef.current, historyRef.current, sparkStroke.current);
      }
    });
  }, [theme, nightMode, textSize, language]);

  useLayoutEffect(() => {
    if (!ringCanvas) return;
    const renderer = new DualRingRenderer(ringCanvas, readRingPalette(ringCanvas));
    rendererRef.current = renderer;
    const onResize = () => renderer.resize();
    window.addEventListener('resize', onResize);
    return () => {
      window.removeEventListener('resize', onResize);
      renderer.dispose();
      if (rendererRef.current === renderer) rendererRef.current = null;
    };
  }, [ringCanvas]);

  useLayoutEffect(() => {
    if (rendererRef.current) rendererRef.current.setPalette(readRingPalette(rootRef.current));
  }, [data?.routingMode, data?.appLockStandalone, running]);

  useEffect(() => {
    if (ballState === 'EDGE_DOCKED' || ballState === 'DRAGGING') return;
    rendererRef.current?.setTarget(running ? rates.down : 0, running ? rates.up : 0,
      running ? trafficState : 'DISCONNECTED');
  }, [ringCanvas, ballState, running, trafficState, rates.down, rates.up]);

  useLayoutEffect(() => {
    if (!running) {
      historyRef.current = new Array(SPARK_SAMPLES).fill(0);
      setRates(previous => previous.down || previous.up ? { down: 0, up: 0 } : previous);
    }
    silentSinceRef.current = Date.now();
    window.clearTimeout(silentTimer.current);
    setTrafficState(running ? 'ACTIVE' : 'DISCONNECTED');
    if (running) silentTimer.current = window.setTimeout(() => setTrafficState('SILENT'), SILENT_DELAY_MS);
  }, [running]);

  useLayoutEffect(() => {
    if (ballState !== 'PANEL_OPEN' || !running) return;
    sparkStroke.current = readRingPalette(rootRef.current).downStart;
    drawSparkline(sparkCanvasRef.current, historyRef.current, sparkStroke.current);
  }, [ballState, running]);

  const runAction = useCallback(async (key: string, command: string, args?: Record<string, unknown>) => {
    if (busyRef.current) return;
    busyRef.current = true;
    setPending(key);
    setError(undefined);
    try {
      const next = await invoke<FloatingBallState | undefined>(command, args);
      if (next && typeof next === 'object' && 'running' in next) {
        setData(next);
      }
    } catch (err) {
      setError(String(err));
    } finally {
      busyRef.current = false;
      setPending(undefined);
    }
  }, []);

  // Reset drag state defensively if window loses focus or OS swallows pointerup.
  useEffect(() => {
    const reset = (event: Event) => {
      if (event.type !== 'blur' && (event as PointerEvent).pointerId !== dragState.current.pointerId) return;
      if (dragState.current.active) {
        dragState.current.active = false;
        dragState.current.dragging = false;
      }
    };
    window.addEventListener('blur', reset);
    document.addEventListener('pointerup', reset);
    document.addEventListener('pointercancel', reset);
    return () => {
      window.removeEventListener('blur', reset);
      document.removeEventListener('pointerup', reset);
      document.removeEventListener('pointercancel', reset);
    };
  }, []);

  // Hover enter / leave with 60ms / 140ms debounce — 100% local zero-IPC GPU morph!
  const handleHitEnter = () => {
    clearHoverTimers();
    if (dragState.current.active || modeRef.current === 'PANEL_OPEN') return;
    if (modeRef.current === 'EDGE_DOCKED') {
      dockPeekTimer.current = window.setTimeout(() => setDockPeek(true), DOCK_PEEK_ENTER_MS);
      return;
    }
    if (modeRef.current === 'IDLE_BALL') {
      hoverEnterTimer.current = window.setTimeout(() => {
        if (!dragState.current.active && modeRef.current === 'IDLE_BALL') {
          setBallState('HOVER_CAPSULE');
        }
      }, HOVER_ENTER_MS);
    }
  };

  const handleHitLeave = () => {
    clearHoverTimers();
    if (modeRef.current === 'EDGE_DOCKED') {
      setDockPeek(false);
      return;
    }
    if (modeRef.current === 'HOVER_CAPSULE') {
      hoverLeaveTimer.current = window.setTimeout(() => {
        if (!dragState.current.active && modeRef.current === 'HOVER_CAPSULE') {
          setBallState('IDLE_BALL');
        }
      }, HOVER_LEAVE_MS);
    }
  };

  // Sync default group filter when panel opens
  useEffect(() => {
    if (ballState === 'PANEL_OPEN') {
      setGroupFilter(data?.selectedGroupId ?? 'ALL');
    }
  }, [ballState, data?.selectedGroupId]);

  const quickNodesLength = data?.quickNodes.length ?? 0;
  useEffect(() => {
    if (ballState !== 'PANEL_OPEN') return;
    if (groupFilter === 'ALL' && quickNodesLength < 500) {
      setGroupNodes(null);
      return;
    }
    const reqId = ++groupNodesReq.current;
    const targetGroupId = groupFilter === 'ALL' ? null : groupFilter;
    let active = true;
    void invoke<FloatingBallNode[]>('floating_ball_group_nodes', { groupId: targetGroupId })
      .then(list => {
        if (!active || reqId !== groupNodesReq.current) return;
        if (Array.isArray(list)) setGroupNodes({ groupId: groupFilter, nodes: list });
        else setGroupNodes(null);
      })
      .catch(() => {
        if (!active || reqId !== groupNodesReq.current) return;
        setGroupNodes(null);
      });
    return () => { active = false; };
  }, [ballState, groupFilter, quickNodesLength]);

  const filteredNodes = useMemo(() => {
    const useRemote = groupNodes && groupNodes.groupId === groupFilter;
    const nodes = useRemote ? groupNodes.nodes : (data?.quickNodes ?? []);
    const term = nodeQuery.trim().toLowerCase();
    return nodes.filter(node => {
      if (!useRemote && groupFilter !== 'ALL' && node.groupId !== groupFilter) return false;
      if (!term) return true;
      return `${node.name} ${node.protocol}`.toLowerCase().includes(term);
    });
  }, [data?.quickNodes, groupNodes, groupFilter, nodeQuery]);

  // Hardware-polled native Rust drag loop (immune to DragFullWindows=0 hollow box, zero DPI drift, cannot stick).
  const handlePointerDown = (event: ReactPointerEvent<HTMLElement>) => {
    if (event.button !== 0 || !event.isPrimary) return;
    clearHoverTimers();
    dragState.current = {
      active: true,
      pointerId: event.pointerId,
      dragging: false,
      startX: event.screenX,
      startY: event.screenY,
      suppressClick: false,
    };
  };

  const handlePointerMove = (event: ReactPointerEvent<HTMLElement>) => {
    const d = dragState.current;
    if (!d.active || d.dragging || d.pointerId !== event.pointerId) return;
    if (!exceededDragThreshold(d.startX, d.startY, event.screenX, event.screenY)) return;
    d.dragging = true;
    d.active = false;
    d.suppressClick = true;
    setDockPeek(false);
    // The native drag event supplies the new anchor after resizing the window.
    // Rendering the compact layout earlier centers it inside the expanded panel.
    void invoke('floating_ball_begin_drag')
      .catch(err => {
        d.suppressClick = false;
        setError(String(err));
      })
      .finally(() => {
        d.dragging = false;
      });
  };

  const handlePointerUp = (event: ReactPointerEvent<HTMLElement>) => {
    if (dragState.current.pointerId === event.pointerId) dragState.current.active = false;
  };

  const handleTogglePanel = (event: ReactMouseEvent<HTMLButtonElement>) => {
    if (dragState.current.suppressClick && event.detail !== 0) {
      dragState.current.suppressClick = false;
      return;
    }
    clearHoverTimers();
    setDockPeek(false);
    if (ballState === 'PANEL_OPEN') {
      const next = data?.dockedEdge && data.autoHide ? 'EDGE_DOCKED' : 'IDLE_BALL';
      setWindowMode(next);
    } else {
      setWindowMode('PANEL_OPEN');
    }
  };

  const standaloneDegraded = !data?.running && data?.appLockStandalone === true && data?.appLockInterceptActive === false;
  const standalone = !data?.running && data?.appLockStandalone === true && !standaloneDegraded;
  const standaloneLabel = standalone ? t('standaloneRunning') : standaloneDegraded ? t('lockInactive') : undefined;
  const c4Mode = data?.running ? data.routingMode : standalone ? 'STANDALONE' : 'OFF';
  const anchorH = data?.panelAnchor?.horizontal ?? (data?.dockedEdge === 'left' ? 'left' : 'right');
  const anchorV = data?.panelAnchor?.vertical ?? 'down';
  const idleSpeed = useMemo(() => formatBallSpeed(data?.running ? rates.down : 0), [data?.running, rates.down]);
  const activeLatency = data?.activeLatencyMs;
  const engine = enginePresentation(t, data);
  const latTone = latencyTone(activeLatency);
  const modeIndex = Math.max(0, MODES.indexOf(data?.routingMode ?? 'RULE'));
  const proxyOn = data?.systemProxyMode === 'AUTO' || data?.systemProxyMode === 'PAC';

  const orbButton = (
    <button
      type="button"
      className="ball-shell"
      ref={expandRef}
      title={error ? errorMessage(error, t) : undefined}
      onPointerEnter={handleHitEnter}
      onPointerLeave={handleHitLeave}
      aria-label={t(ballState === 'PANEL_OPEN' ? 'floatingCollapse' : 'floatingExpand')}
      aria-expanded={ballState === 'PANEL_OPEN'}
      aria-description={standaloneLabel}
      onPointerDown={handlePointerDown}
      onPointerMove={handlePointerMove}
      onPointerUp={handlePointerUp}
      onPointerCancel={handlePointerUp}
      onClick={handleTogglePanel}
    >
      <span className="ring-stage" aria-hidden="true">
        <canvas ref={setRingCanvas} className="ring-canvas" />
        <span className="ring-center">
          <span className="ring-speed-val">{data?.running ? idleSpeed.value : standalone ? <ShieldCheck size={18} /> : 'OFF'}</span>
          {data?.running && <span className="ring-speed-unit">{idleSpeed.unit}</span>}
        </span>
        <span className="ring-mode-dot" />
      </span>
      <span className="capsule-drawer" aria-hidden="true">
        <span className="capsule-speed">{standaloneLabel ?? `↓ ${formatCapsuleSpeed(data?.running ? rates.down : 0)}/s`}</span>
        {!standalone && <span className="capsule-meta">
          <span className="capsule-latency" data-tone={latTone}>
            {activeLatency == null ? '—' : activeLatency <= 0 ? t('timedOut') : `${activeLatency}ms`}
          </span>
          <span className="capsule-badge">{data?.running ? t(MODE_KEYS[data.routingMode]) : t('stopped')}</span>
        </span>}
      </span>
    </button>
  );

  // ── EDGE_DOCKED: Flush 0px-gap ice-crystal crescent ────────────────────
  if (ballState === 'EDGE_DOCKED') {
    const dockSide = data?.dockedEdge ?? 'left';
    const tip = [data?.running ? `↓ ${formatCapsuleSpeed(rates.down)}/s` : standaloneLabel ?? 'OFF', !standalone && activeLatency && activeLatency > 0 && `${activeLatency}ms`, engine.detail].filter(Boolean).join(' · ');
    return (
      <div
        ref={rootRef}
        className="c4-root"
        data-state="EDGE_DOCKED"
        data-docked={dockSide}
        data-c4-mode={c4Mode}
        style={{ '--c4-rest-opacity': data?.opacity ?? 0.88 } as CSSProperties}
        onPointerEnter={handleHitEnter}
        onPointerLeave={handleHitLeave}
      >
        <button
          type="button"
          className="c4-crescent"
          ref={expandRef}
          data-peek={dockPeek}
          aria-label={t('floatingExpand')}
          aria-expanded={false}
          title={tip}
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerUp}
          onClick={handleTogglePanel}
        >
          <span className="c4-crescent-bar" aria-hidden="true" />
          <span className="c4-crescent-dot" aria-hidden="true" />
        </button>
      </div>
    );
  }

  // ── PANEL_OPEN: Orb morphs seamlessly into the 264px Bento Command Panel ─
  if (ballState === 'PANEL_OPEN' && data) {
    const closePanel = () => {
      clearHoverTimers();
      setDockPeek(false);
      setWindowMode(data.dockedEdge && data.autoHide ? 'EDGE_DOCKED' : 'IDLE_BALL');
    };
    const searchPlaceholder = t('floatingSearchNodes');
    const nextOpacity = opacityPresets.find(value => value > data.opacity + 0.001) ?? opacityPresets[0];

    return (
      <div
        ref={rootRef}
        className="c4-root"
        data-state="PANEL_OPEN"
        data-c4-mode={c4Mode}
        data-anchor-h={anchorH}
        data-anchor-v={anchorV}
        onKeyDown={event => {
          if (!event.defaultPrevented && !event.nativeEvent.isComposing && event.key === 'Escape') {
            event.preventDefault();
            closePanel();
          }
        }}
      >
        <div className="c4-panel-shell" data-anchor-h={anchorH} data-anchor-v={anchorV}>
          <section className="c4-bento-panel" aria-label={t('floatingBall')}>
            {/* 1) Unified Glass Hero Telemetry Card (draggable header + rates + latency + ping) */}
            <section className="c4-hero-card">
              <header
                className="c4-panel-header"
                onPointerDown={handlePointerDown}
                onPointerMove={handlePointerMove}
                onPointerUp={handlePointerUp}
                onPointerCancel={handlePointerUp}
              >
                <span className="c4-header-status">
                  <span className="c4-header-dot" aria-hidden="true" />
                  <span className="c4-header-title" title={standaloneLabel ?? data.activeServerName ?? undefined}>
                    {standaloneLabel ?? data.activeServerName ?? t('floatingBall')}
                  </span>
                </span>
                {activeLatency != null && (
                  <span
                    className={'c4-ms-pill' + (!data.running ? ' is-cached' : '')}
                    data-tone={latTone}
                    title={!data.running ? `${t('cachedValue')} · ${activeLatency <= 0 ? t('timedOut') : `${activeLatency}ms`}` : undefined}
                  >
                    {activeLatency <= 0 ? t('timedOut') : `${activeLatency}ms`}
                  </span>
                )}
                <button
                  type="button"
                  className="c4-glass-circle-btn"
                  disabled={Boolean(pending) || data.exitIpLoading}
                  aria-label={t('floatingRefreshIp')}
                  title={t('floatingRefreshIp')}
                  onPointerDown={event => event.stopPropagation()}
                  onClick={() => void runAction('ip', 'floating_ball_lookup_exit_ip')}
                >
                  <Globe size={12} className={(pending === 'ip' || data.exitIpLoading) ? 'c4-spinning' : undefined} aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className="c4-glass-circle-btn"
                  disabled={Boolean(pending) || !filteredNodes.length}
                  aria-label={t('realDelay')}
                  title={t('realDelay')}
                  onPointerDown={event => event.stopPropagation()}
                  onClick={() => void runAction('ping', 'floating_ball_ping_nodes', { groupId: groupFilter === 'ALL' ? null : groupFilter })}
                >
                  <RefreshCw size={12} className={pending === 'ping' ? 'c4-spinning' : undefined} />
                </button>
                <button
                  type="button"
                  className="c4-glass-circle-btn"
                  ref={collapseRef}
                  aria-label={t('floatingCollapse')}
                  title={t('floatingCollapse')}
                  onPointerDown={event => event.stopPropagation()}
                  onClick={closePanel}
                >
                  <Minimize2 size={12} aria-hidden="true" />
                </button>
              </header>

              <div className="c4-hero-meta">
                <span className="c4-lat-label" tabIndex={0} aria-label={engine.detail} title={engine.detail}>
                  <span>{engine.label}</span>
                  {data.running && data.activeProtocol && <span className="c4-proto-tag">· {data.activeProtocol}</span>}
                  {engine.bridge && <GitMerge size={10} className="engine-bridge-icon" role="img" aria-label={[engine.bridge.label, engine.bridge.version].filter(Boolean).join(' · ')} />}
                </span>
                <span className="c4-rates-inline">
                  <b className="dn">↓ {formatCapsuleSpeed(data.running ? rates.down : 0)}</b>
                  <span className="up">↑ {formatCapsuleSpeed(data.running ? rates.up : 0)}</span>
                </span>
              </div>

              {data.exitIpInfo && (
                <div className="c4-hero-ip-row">
                  <button
                    type="button"
                    className={'c4-exit-ip-chip' + (!data.running ? ' is-cached' : '')}
                    disabled={Boolean(pending) || data.exitIpLoading}
                    title={(!data.running ? `${t('cachedValue')} · ` : '') + data.exitIpInfo + ' · ' + t('floatingRefreshIp')}
                    onClick={() => void runAction('ip', 'floating_ball_lookup_exit_ip')}
                  >
                    <Globe size={10} className={(pending === 'ip' || data.exitIpLoading) ? 'c4-spinning' : undefined} aria-hidden="true" />
                    <span>{data.exitIpInfo}</span>
                  </button>
                </div>
              )}

              {running && <canvas ref={sparkCanvasRef} className="c4-spark-canvas" aria-hidden="true" />}
            </section>

            {/* 2) Segmented mode control */}
            <div className="c4-seg" role="group" aria-label={t('proxyMode')}>
              <span
                className="seg-indicator"
                style={{ transform: `translateX(${modeIndex * 100}%)` }}
                aria-hidden="true"
              />
              {MODES.map(mode => (
                <button
                  key={mode}
                  type="button"
                  aria-pressed={data.routingMode === mode}
                  disabled={Boolean(pending)}
                  onClick={() => void runAction('mode', 'floating_ball_set_routing_mode', { mode })}
                >
                  {t(MODE_KEYS[mode])}
                </button>
              ))}
            </div>

            {/* 3) White + Transparent Glass Pill Toggles */}
            <div className="c4-toggle-row">
              <button
                type="button"
                className="c4-toggle-btn"
                aria-pressed={proxyOn}
                disabled={Boolean(pending) || (!data.running && !proxyOn)}
                onClick={() => void runAction('proxy', 'floating_ball_toggle_proxy')}
              >
                <span>{t('systemProxy')}</span>
                <span className="c4-mini-switch" aria-hidden="true" />
              </button>
              <button
                type="button"
                className="c4-toggle-btn"
                aria-pressed={data.tunEnabled}
                disabled={Boolean(pending) || (!data.activeServerId && !data.tunEnabled)}
                onClick={() => void runAction('tun', 'floating_ball_toggle_tun')}
              >
                <span>TUN</span>
                <span className="c4-mini-switch" aria-hidden="true" />
              </button>
            </div>

            {/* 4) Group pills + Node search */}
            {data.groups.length > 0 && (
              <div
                className="c4-group-tabs"
                role="group"
                aria-label={t('group')}
                onWheel={event => {
                  event.currentTarget.scrollLeft += event.deltaY;
                }}
              >
                <button
                  type="button"
                  aria-pressed={groupFilter === 'ALL'}
                  className="c4-group-pill"
                  onClick={() => setGroupFilter('ALL')}
                >
                  {t('allGroups')}
                </button>
                {data.groups.map(group => (
                  <button
                    key={group.id}
                    type="button"
                    aria-pressed={groupFilter === group.id}
                    className="c4-group-pill"
                    title={group.name}
                    onClick={() => setGroupFilter(group.id)}
                  >
                    {group.name}
                  </button>
                ))}
              </div>
            )}

            <div className="c4-search-box">
              <Search size={12} aria-hidden="true" />
              <input
                type="search"
                value={nodeQuery}
                onKeyDown={event => {
                  if (!event.nativeEvent.isComposing && event.key === 'Escape' && nodeQuery) {
                    event.preventDefault();
                    setNodeQuery('');
                  }
                }}
                aria-label={searchPlaceholder}
                placeholder={searchPlaceholder}
                onChange={event => setNodeQuery(event.target.value)}
              />
              {nodeQuery && (
                <button
                  type="button"
                  className="c4-search-clear"
                  aria-label={t('clearSearch')}
                  onClick={() => setNodeQuery('')}
                >
                  <X size={11} aria-hidden="true" />
                </button>
              )}
            </div>

            {/* 5) Flex-bounded node selector (never clips footer) */}
            <div className="c4-node-list" aria-label={t('nodes')}>
              {filteredNodes.length === 0 && <div className="c4-empty">{t(nodeQuery.trim() ? 'noResults' : 'emptyGroup')}</div>}
              {filteredNodes.map(node => {
                const active = node.id === data.activeServerId;
                const tone = latencyTone(node.latencyMs);
                return (
                  <button
                    key={node.id}
                    type="button"
                    className="c4-node-row"
                    aria-pressed={active}
                    disabled={Boolean(pending)}
                    onClick={() => void runAction('node', 'floating_ball_activate_node', { serverId: node.id })}
                  >
                    <span className="c4-node-name" title={node.name}>{node.name}</span>
                    <span className="c4-ms-pill" data-tone={tone}>
                      {node.latencyMs == null ? '—' : node.latencyMs <= 0 ? t('timedOut') : `${node.latencyMs}ms`}
                    </span>
                  </button>
                );
              })}
            </div>

            {error && <div className="c4-error" role="alert">{errorMessage(error, t)}</div>}

            {/* 6) Single-row Balanced Floating Glass Dock Footer */}
            <footer className="c4-footer">
              <button
                type="button"
                className="c4-dock-main"
                onClick={() => void runAction('open', 'floating_ball_open_main')}
              >
                <Monitor size={12} aria-hidden="true" />
                <span>{t('floatingOpenMain')}</span>
              </button>
              <div className="c4-footer-actions">
                <button
                  type="button"
                  className="c4-dock-chip"
                  aria-pressed={data.autoHide}
                  aria-label={t('floatingAutoHide')}
                  title={t('floatingAutoHide')}
                  disabled={Boolean(pending)}
                  onClick={() => void runAction('autoHide', 'floating_ball_set_auto_hide', { enabled: !data.autoHide })}
                >
                  <Magnet size={12} aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className="c4-dock-chip c4-dock-opacity"
                  disabled={Boolean(pending)}
                  aria-label={`${t('floatingOpacity')} ${Math.round(data.opacity * 100)}%`}
                  title={t('floatingOpacity')}
                  onClick={() => void runAction('opacity', 'floating_ball_set_opacity', { opacity: nextOpacity })}
                >
                  {Math.round(data.opacity * 100)}%
                </button>
                <button
                  type="button"
                  className="c4-dock-chip"
                  aria-label={t('floatingHide')}
                  title={t('floatingHide')}
                  onClick={() => void runAction('hide', 'floating_ball_hide')}
                >
                  <EyeOff size={12} aria-hidden="true" />
                </button>
              </div>
            </footer>
          </section>
        </div>
      </div>
    );
  }

  // ── IDLE_BALL / HOVER_CAPSULE / DRAGGING ────────────────────────────────
  return (
    <div
      ref={rootRef}
      className="c4-root"
      data-state={ballState}
      data-c4-mode={c4Mode}
      data-traffic={data?.running ? trafficState : 'DISCONNECTED'}
      data-anchor-h={anchorH}
      style={{ '--c4-rest-opacity': data?.opacity ?? 0.92 } as CSSProperties}
    >
      <div className="ball-hit-zone">
        {orbButton}
      </div>
    </div>
  );
}

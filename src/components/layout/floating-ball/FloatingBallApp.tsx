import { invoke } from '@tauri-apps/api/core';
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow';
import { EyeOff, Minimize2, Monitor, RefreshCw, Search, X } from 'lucide-react';
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type PointerEvent as ReactPointerEvent,
} from 'react';
import { useTranslation } from 'react-i18next';
import i18n, { errorMessage } from '../../../i18n';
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
  latencyBarRatio,
  latencyTone,
  SILENT_THRESHOLD_BYTES,
} from './state-machine';
import type { BallState, FloatingBallState, TrafficSubState, TrafficTick } from './types';
import './floating-ball.css';

const SPARK_SAMPLES = 24;
const MODES: readonly RoutingMode[] = ['RULE', 'GLOBAL', 'DIRECT'];
const MODE_SHORT: Record<RoutingMode, string> = { RULE: 'RULE', GLOBAL: 'GLBL', DIRECT: 'DIR' };
const MODE_KEYS: Record<RoutingMode, string> = { RULE: 'rule', GLOBAL: 'global', DIRECT: 'direct' };

function drawSparkline(canvas: HTMLCanvasElement | null, samples: number[], color: string) {
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const dpr = Math.min(window.devicePixelRatio || 1, 3);
  const w = 58;
  const h = 30;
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
  const [nodeQuery, setNodeQuery] = useState('');

  const rootRef = useRef<HTMLDivElement>(null);
  const ringCanvasRef = useRef<HTMLCanvasElement>(null);
  const sparkCanvasRef = useRef<HTMLCanvasElement>(null);
  const rendererRef = useRef<DualRingRenderer | null>(null);
  const historyRef = useRef<number[]>(new Array(SPARK_SAMPLES).fill(0));
  const silentSinceRef = useRef<number>(Date.now());
  const modeRef = useRef<BallState>('IDLE_BALL');
  const busyRef = useRef(false);

  const hoverEnterTimer = useRef<number | undefined>(undefined);
  const hoverLeaveTimer = useRef<number | undefined>(undefined);
  const dockPeekTimer = useRef<number | undefined>(undefined);
  const dragRaf = useRef<number | undefined>(undefined);
  const dragState = useRef<{
    active: boolean;
    dragging: boolean;
    startX: number;
    startY: number;
    suppressClick: boolean;
  }>({
    active: false,
    dragging: false,
    startX: 0,
    startY: 0,
    suppressClick: false,
  });

  modeRef.current = ballState;

  const setWindowMode = useCallback((next: BallState) => {
    setBallState(next);
    // IDLE_BALL and HOVER_CAPSULE share the fixed 168x84 window: NEVER resize/move OS window on hover!
    if (next === 'DRAGGING' || next === 'IDLE_BALL' || next === 'HOVER_CAPSULE') {
      if (modeRef.current === 'PANEL_OPEN' || modeRef.current === 'EDGE_DOCKED') {
        void invoke<FloatingBallState>('floating_ball_set_mode', { mode: next })
          .then(snapshot => setData(snapshot))
          .catch(() => {});
      }
      return;
    }
    void invoke<FloatingBallState>('floating_ball_set_mode', { mode: next })
      .then(snapshot => setData(snapshot))
      .catch(() => {});
  }, []);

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
      setData(payload);
      if (payload.dragging) {
        setBallState('DRAGGING');
      } else if (payload.expanded) {
        setBallState('PANEL_OPEN');
      } else if (payload.dockedEdge && payload.autoHide && !payload.peeking) {
        setBallState('EDGE_DOCKED');
      } else {
        setBallState(previous => previous === 'HOVER_CAPSULE' ? previous : 'IDLE_BALL');
      }
    });
    const trafficSub = win.listen<TrafficTick>('runtime://traffic', ({ payload }) => {
      if (!mounted) return;
      const down = (payload.proxyDown ?? 0) + (payload.directDown ?? 0);
      const up = (payload.proxyUp ?? 0) + (payload.directUp ?? 0);
      const total = down + up;
      if (total >= SILENT_THRESHOLD_BYTES) {
        silentSinceRef.current = Date.now();
      }
      const nextSub = classifyTraffic(true, down, up, Date.now() - silentSinceRef.current);
      setTrafficState(nextSub);
      setRates({ down, up });
      historyRef.current = [...historyRef.current.slice(-(SPARK_SAMPLES - 1)), down];
      rendererRef.current?.setTarget(down, up, nextSub);
      if (modeRef.current === 'PANEL_OPEN' && sparkCanvasRef.current) {
        const stroke = getComputedStyle(rootRef.current ?? document.documentElement)
          .getPropertyValue('--c4-ring-down-start')
          .trim() || '#38BDF8';
        drawSparkline(sparkCanvasRef.current, historyRef.current, stroke);
      }
    });
    void invoke<FloatingBallState>('floating_ball_state')
      .then(snapshot => {
        if (!mounted) return;
        setData(snapshot);
        if (snapshot.dragging) setBallState('DRAGGING');
        else if (snapshot.expanded) setBallState('PANEL_OPEN');
        else if (snapshot.dockedEdge && snapshot.autoHide && !snapshot.peeking) setBallState('EDGE_DOCKED');
        else setBallState('IDLE_BALL');
      })
      .catch(err => {
        if (mounted) setError(String(err));
      });
    return () => {
      mounted = false;
      clearHoverTimers();
      if (dragRaf.current !== undefined) cancelAnimationFrame(dragRaf.current);
      void stateSub.then(u => u()).catch(() => {});
      void trafficSub.then(u => u()).catch(() => {});
    };
  }, []);

  // Theme & language sync
  const theme = data?.theme;
  const nightMode = data?.nightMode;
  const textSize = data?.textSize;
  const language = data?.language;
  useLayoutEffect(() => {
    if (!theme || !nightMode || !textSize || !language) return;
    void i18n.changeLanguage(language);
    return watchTheme({ theme, nightMode, textSize, language }, () => {
      rendererRef.current?.setPalette(readRingPalette(rootRef.current));
    });
  }, [theme, nightMode, textSize, language]);

  // Mount/dispose DPR-adaptive dual ring canvas renderer
  useLayoutEffect(() => {
    const canvas = ringCanvasRef.current;
    if (!canvas) {
      rendererRef.current?.dispose();
      rendererRef.current = null;
      return;
    }
    const renderer = new DualRingRenderer(canvas, readRingPalette(rootRef.current));
    rendererRef.current = renderer;
    renderer.setTarget(
      data?.running ? rates.down : 0,
      data?.running ? rates.up : 0,
      data?.running ? trafficState : 'DISCONNECTED',
    );
    const onResize = () => renderer.resize();
    window.addEventListener('resize', onResize);
    return () => {
      window.removeEventListener('resize', onResize);
      renderer.dispose();
      if (rendererRef.current === renderer) rendererRef.current = null;
    };
  }, [ballState === 'EDGE_DOCKED']);

  // Keep canvas in sync when running status or theme changes
  useEffect(() => {
    if (!data) return;
    const sub: TrafficSubState = !data.running ? 'DISCONNECTED' : trafficState;
    rendererRef.current?.setPalette(readRingPalette(rootRef.current));
    rendererRef.current?.setTarget(data.running ? rates.down : 0, data.running ? rates.up : 0, sub);
  }, [data?.running, data?.routingMode, theme, nightMode, trafficState, rates.down, rates.up]);

  // Initial sparkline draw when Bento panel opens
  useEffect(() => {
    if (ballState === 'PANEL_OPEN' && sparkCanvasRef.current) {
      const stroke = getComputedStyle(rootRef.current ?? document.documentElement)
        .getPropertyValue('--c4-ring-down-start')
        .trim() || '#38BDF8';
      drawSparkline(sparkCanvasRef.current, historyRef.current, stroke);
    }
  }, [ballState, theme, nightMode]);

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
    const reset = () => {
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
      setNodeQuery('');
    }
  }, [ballState, data?.selectedGroupId]);

  const filteredNodes = useMemo(() => {
    const nodes = data?.quickNodes ?? [];
    const term = nodeQuery.trim().toLowerCase();
    return nodes.filter(node => {
      if (groupFilter !== 'ALL' && node.groupId !== groupFilter) return false;
      if (!term) return true;
      return `${node.name} ${node.protocol}`.toLowerCase().includes(term);
    });
  }, [data?.quickNodes, groupFilter, nodeQuery]);

  // Hardware-polled native Rust drag loop (immune to DragFullWindows=0 hollow box, zero DPI drift, cannot stick).
  const handlePointerDown = (event: ReactPointerEvent<HTMLElement>) => {
    if (event.button !== 0 || !event.isPrimary) return;
    clearHoverTimers();
    dragState.current = {
      active: true,
      dragging: false,
      startX: event.screenX,
      startY: event.screenY,
      suppressClick: false,
    };
  };

  const handlePointerMove = (event: ReactPointerEvent<HTMLElement>) => {
    const d = dragState.current;
    if (!d.active || d.dragging) return;
    if (!exceededDragThreshold(d.startX, d.startY, event.screenX, event.screenY)) return;
    d.dragging = true;
    d.active = false;
    d.suppressClick = true;
    setDockPeek(false);
    // The native drag event supplies the new anchor after resizing the window.
    // Rendering the compact layout earlier centers it inside the expanded panel.
    void invoke('floating_ball_begin_drag')
      .catch(console.error)
      .finally(() => {
        d.dragging = false;
      });
  };

  const handlePointerUp = () => {
    dragState.current.active = false;
  };

  const handleTogglePanel = () => {
    if (dragState.current.suppressClick) {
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

  const c4Mode = !data?.running ? 'OFF' : data.routingMode;
  const anchorH = data?.panelAnchor?.horizontal ?? (data?.dockedEdge === 'left' ? 'left' : 'right');
  const anchorV = data?.panelAnchor?.vertical ?? 'down';
  const idleSpeed = useMemo(() => formatBallSpeed(data?.running ? rates.down : 0), [data?.running, rates.down]);
  const activeLatency = data?.activeLatencyMs;
  const latTone = latencyTone(activeLatency);
  const modeIndex = Math.max(0, MODES.indexOf(data?.routingMode ?? 'RULE'));
  const proxyOn = data?.systemProxyMode === 'AUTO' || data?.systemProxyMode === 'PAC';

  const orbButton = (
    <button
      type="button"
      className="ball-shell"
      aria-label={t(ballState === 'PANEL_OPEN' ? 'floatingCollapse' : 'floatingExpand')}
      aria-expanded={ballState === 'PANEL_OPEN'}
      onPointerDown={handlePointerDown}
      onPointerMove={handlePointerMove}
      onPointerUp={handlePointerUp}
      onPointerCancel={handlePointerUp}
      onClick={handleTogglePanel}
    >
      <span className="ring-stage" aria-hidden="true">
        <canvas ref={ringCanvasRef} className="ring-canvas" />
        <span className="ring-center">
          <span className="ring-speed-val">{data?.running ? idleSpeed.value : 'OFF'}</span>
          {data?.running && <span className="ring-speed-unit">{idleSpeed.unit}</span>}
        </span>
        <span className="ring-mode-dot" />
      </span>
      <span className="capsule-drawer" aria-hidden="true">
        <span className="capsule-speed">↓ {formatCapsuleSpeed(data?.running ? rates.down : 0)}/s</span>
        <span className="capsule-meta">
          <span className="capsule-latency" data-tone={latTone}>
            {activeLatency == null ? '—' : activeLatency <= 0 ? t('timedOut') : `${activeLatency}ms`}
          </span>
          <span className="capsule-badge">{MODE_SHORT[data?.routingMode ?? 'RULE']}</span>
        </span>
      </span>
    </button>
  );

  // ── EDGE_DOCKED: Flush 0px-gap ice-crystal crescent ────────────────────
  if (ballState === 'EDGE_DOCKED') {
    const dockSide = data?.dockedEdge ?? 'left';
    const tip = `${data?.running ? `↓ ${formatCapsuleSpeed(rates.down)}/s` : 'OFF'}${activeLatency && activeLatency > 0 ? ` · ${activeLatency}ms` : ''}`;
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
    const isZh = (data.language ?? 'zh-CN').startsWith('zh');
    const allGroupLabel = isZh ? '全部' : 'All';
    const searchPlaceholder = isZh ? '搜索节点或协议...' : 'Search nodes...';

    return (
      <div
        ref={rootRef}
        className="c4-root"
        data-state="PANEL_OPEN"
        data-c4-mode={c4Mode}
        data-anchor-h={anchorH}
        data-anchor-v={anchorV}
        onKeyDown={event => {
          if (event.key === 'Escape') {
            event.preventDefault();
            closePanel();
          }
        }}
      >
        <div className="c4-panel-shell" data-anchor-h={anchorH} data-anchor-v={anchorV}>
          <section className="c4-bento-panel" aria-label={t('floatingBall')}>
            {/* 0) Morph header (draggable back into orb + collapse button) */}
            <header
              className="c4-panel-header"
              onPointerDown={handlePointerDown}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerUp}
              onPointerCancel={handlePointerUp}
            >
              <span className="c4-header-status">
                <span className="c4-header-dot" aria-hidden="true" />
                <span className="c4-header-title" title={data.activeServerName ?? undefined}>
                  {data.activeServerName ?? t('floatingBall')}
                </span>
              </span>
              <button
                type="button"
                className="c4-mini-icon-btn"
                aria-label={t('floatingCollapse')}
                title={t('floatingCollapse')}
                onPointerDown={event => event.stopPropagation()}
                onClick={closePanel}
              >
                <Minimize2 size={13} aria-hidden="true" />
              </button>
            </header>

            {/* 1) Segmented mode control */}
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

            {/* 2) Compact telemetry Bento */}
            <div className="c4-telem-row">
              <div className="c4-telem-card">
                <div className="c4-rates-col">
                  <span className="dn">↓ {formatCapsuleSpeed(data.running ? rates.down : 0)}/s</span>
                  <span className="up">↑ {formatCapsuleSpeed(data.running ? rates.up : 0)}/s</span>
                </div>
                <canvas ref={sparkCanvasRef} className="c4-spark-canvas" aria-hidden="true" />
              </div>
              <div className="c4-telem-card">
                <div className="c4-lat-info">
                  <span className="c4-lat-val" data-tone={latTone}>
                    {activeLatency == null ? '—' : activeLatency <= 0 ? 'ERR' : `${activeLatency}ms`}
                  </span>
                  <span className="c4-lat-label">{data.engineName}</span>
                </div>
                <button
                  type="button"
                  className="c4-mini-icon-btn"
                  disabled={Boolean(pending) || !data.quickNodes.length}
                  aria-label={t('realDelay')}
                  title={t('realDelay')}
                  onClick={() => void runAction('ping', 'floating_ball_ping_nodes')}
                >
                  <RefreshCw size={13} className={pending === 'ping' ? 'c4-spinning' : undefined} />
                </button>
              </div>
            </div>

            {/* 3) Independent quick toggles */}
            <div className="c4-toggle-row">
              <button
                type="button"
                className="c4-toggle-btn"
                aria-pressed={proxyOn}
                disabled={Boolean(pending) || (!data.running && !proxyOn)}
                onClick={() => void runAction('proxy', 'floating_ball_toggle_proxy')}
              >
                <span>{t('systemProxy')}</span>
                <span className="c4-toggle-dot" aria-hidden="true" />
              </button>
              <button
                type="button"
                className="c4-toggle-btn"
                aria-pressed={data.tunEnabled}
                disabled={Boolean(pending) || (!data.activeServerId && !data.tunEnabled)}
                onClick={() => void runAction('tun', 'floating_ball_toggle_tun')}
              >
                <span>TUN</span>
                <span className="c4-toggle-dot" aria-hidden="true" />
              </button>
            </div>

            {/* 4) Group pills + Node search */}
            {data.groups.length > 0 && (
              <div
                className="c4-group-tabs"
                role="tablist"
                aria-label={t('groups')}
                onWheel={event => {
                  event.currentTarget.scrollLeft += event.deltaY;
                }}
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={groupFilter === 'ALL'}
                  className="c4-group-pill"
                  onClick={() => setGroupFilter('ALL')}
                >
                  {allGroupLabel}
                </button>
                {data.groups.map(group => (
                  <button
                    key={group.id}
                    type="button"
                    role="tab"
                    aria-selected={groupFilter === group.id}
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
                type="text"
                value={nodeQuery}
                aria-label={searchPlaceholder}
                placeholder={searchPlaceholder}
                onChange={event => setNodeQuery(event.target.value)}
              />
              {nodeQuery && (
                <button
                  type="button"
                  className="c4-search-clear"
                  aria-label="Clear"
                  onClick={() => setNodeQuery('')}
                >
                  <X size={11} aria-hidden="true" />
                </button>
              )}
            </div>

            {/* 5) Flex-bounded node selector (never clips footer) */}
            <div className="c4-node-list" aria-label={t('nodes')}>
              {filteredNodes.length === 0 && <div className="c4-empty">{t('emptyGroup')}</div>}
              {filteredNodes.map(node => {
                const active = node.id === data.activeServerId;
                const tone = latencyTone(node.latencyMs);
                const ratio = latencyBarRatio(node.latencyMs);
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
                    <span className="c4-node-ms" data-tone={tone}>
                      {node.latencyMs == null ? '—' : node.latencyMs <= 0 ? 'ERR' : `${node.latencyMs}ms`}
                    </span>
                    <span
                      className="c4-node-bar"
                      data-tone={tone}
                      style={{ transform: `scaleX(${ratio})` }}
                      aria-hidden="true"
                    />
                  </button>
                );
              })}
            </div>

            {error && <div className="c4-error" role="alert">{errorMessage(error, t)}</div>}

            <footer className="c4-footer">
              <button
                type="button"
                className="c4-footer-link"
                onClick={() => void runAction('open', 'floating_ball_open_main')}
              >
                <Monitor size={12} aria-hidden="true" />
                {t('floatingOpenMain')}
              </button>
              <div className="c4-footer-actions">
                <button
                  type="button"
                  className="c4-mini-icon-btn"
                  aria-label={t('floatingHide')}
                  title={t('floatingHide')}
                  onClick={() => void runAction('hide', 'floating_ball_hide')}
                >
                  <EyeOff size={13} aria-hidden="true" />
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
      <div
        className="ball-hit-zone"
        onPointerEnter={handleHitEnter}
        onPointerLeave={handleHitLeave}
      >
        {orbButton}
      </div>
    </div>
  );
}

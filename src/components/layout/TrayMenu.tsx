import * as Dropdown from '@radix-ui/react-dropdown-menu';
import { invoke } from '@tauri-apps/api/core';
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow';
import { Check, ChevronDown, CircleDot, Power, ClipboardPaste, ExternalLink, GitMerge, LogOut, RefreshCcw, ScanQrCode, Search, Settings2, ShieldAlert, Terminal } from 'lucide-react';
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import i18n from '../../i18n';
import { enginePresentation } from '../../lib/runtimePresentation';
import { watchTheme } from '../../lib/theme';
import type { EngineBridgeStatus } from '../../types/ipc';
import type { AppSettings } from '../../types/models';
import './tray-menu.css';

interface Entry {
  id: string;
  label: string;
  current: string | null;
  items: Entry[];
  enabled: boolean;
  checked: boolean | null;
}

export interface MenuData extends Pick<AppSettings, 'theme' | 'nightMode' | 'textSize' | 'language'>, EngineBridgeStatus {
  groups: Entry[][];
  coreReady?: boolean;
  nodes?: Array<{
    id: string;
    name: string;
    protocol: string;
    latencyMs: number | null;
    groupId: string;
    selected: boolean;
  }>;
  running?: boolean;
  appLockStandalone?: boolean;
  appLockInterceptActive?: boolean;
  activeEngine?: string;
  engineName?: string;
  systemProxyEnabled?: boolean;
  tunEnabled?: boolean;
  isAdmin?: boolean;
  activeNodeName?: string | null;
  activeProtocol?: string | null;
  activeLatencyMs?: number | null;
}

interface TrafficPayload {
  proxyUp: number;
  proxyDown: number;
  directUp: number;
  directDown: number;
}

interface TrayMenuProps {
  initialStatePromise?: Promise<MenuData | undefined>;
}

const SPARK_POINTS = 24;

function formatRateCompact(value: number): string {
  if (!Number.isFinite(value) || value <= 0) return '0B';
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(value >= 10 * 1024 * 1024 ? 0 : 1)}M`;
  if (value >= 1024) return `${(value / 1024).toFixed(value >= 100 * 1024 ? 0 : 0)}K`;
  return `${Math.round(value)}B`;
}

function findEntry(groups: Entry[][] | undefined, id: string): Entry | undefined {
  if (!groups) return undefined;
  for (const group of groups) {
    for (const entry of group) {
      if (entry.id === id) return entry;
    }
  }
  return undefined;
}

function latencyBadgeClass(ms: number | null | undefined): string {
  if (ms == null) return '';
  if (ms <= 0 || ms > 180) return 'tray-ms-badge is-err';
  if (ms > 80) return 'tray-ms-badge is-warn';
  return 'tray-ms-badge';
}

function Sparkline({ samples }: { samples: number[] }) {
  const { linePath, areaPath } = useMemo(() => {
    const data = samples.length >= 2 ? samples : [0, 0];
    const peak = Math.max(1024, ...data);
    const width = 240;
    const height = 26;
    const step = width / Math.max(1, data.length - 1);
    const coords = data.map((v, i) => {
      const ratio = Math.min(1, Math.log10(v / 1024 + 1) / Math.log10(peak / 1024 + 1));
      const x = i * step;
      const y = height - 2 - ratio * (height - 5);
      return { x, y };
    });
    const line = coords.reduce((path, { x, y }, index) => {
      if (!index) return `M0 ${y}`;
      const mid = x - step / 2;
      return `${path} C${mid} ${coords[index - 1]?.y ?? y} ${mid} ${y} ${x} ${y}`;
    }, '');
    const area = `${line} L${width} ${height} L0 ${height} Z`;
    return { linePath: line, areaPath: area };
  }, [samples]);

  return (
    <svg className="tray-spark" viewBox="0 0 240 26" preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id="traySparkFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="var(--ice-primary)" stopOpacity="0.32" />
          <stop offset="100%" stopColor="var(--ice-primary)" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={areaPath} fill="url(#traySparkFill)" />
      <path
        d={linePath}
        fill="none"
        stroke="var(--ice-primary)"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

const uiCopy = {
  'zh-CN': {
    back: '返回', search: '搜索节点或协议', empty: '无匹配节点', unavailable: '内核未就绪',
    start: '启动内核', stop: '停止全局代理', ball: '悬浮球',
    stopped: '已停止',
    systemProxy: '系统代理',
    tun: 'TUN 模式',
    tunElevateHint: '点击将请求管理员权限并自动开启 TUN',
    import: '导入',
    scan: '扫码',
    update: '更新',
    openMain: '打开主工作台',
    terminal: '终端',
    settings: '设置',
    exit: '退出',
    route: '路由',
    group: '订阅分组',
    node: '节点',
    timeout: '超时',
  },
  'zh-TW': {
    back: '返回', search: '搜尋節點或協定', empty: '無符合節點', unavailable: '核心尚未就緒',
    start: '啟動核心', stop: '停止全域代理', ball: '懸浮球',
    stopped: '已停止',
    systemProxy: '系統代理',
    tun: 'TUN 模式',
    tunElevateHint: '點擊將請求管理員權限並自動開啟 TUN',
    import: '匯入',
    scan: '掃碼',
    update: '更新',
    openMain: '開啟主工作台',
    terminal: '終端',
    settings: '設定',
    exit: '結束',
    route: '路由',
    group: '訂閱分組',
    node: '節點',
    timeout: '逾時',
  },
  en: {
    back: 'Back', search: 'Search nodes or protocols', empty: 'No matching nodes', unavailable: 'Core unavailable',
    start: 'Start core', stop: 'Stop global proxy', ball: 'Floating ball',
    stopped: 'Stopped',
    systemProxy: 'System Proxy',
    tun: 'TUN Mode',
    tunElevateHint: 'Click to elevate as admin and enable TUN',
    import: 'Import',
    scan: 'Scan QR',
    update: 'Update',
    openMain: 'Open IceDesk',
    terminal: 'Terminal',
    settings: 'Settings',
    exit: 'Quit',
    route: 'Route',
    group: 'Group',
    node: 'Node',
    timeout: 'Timeout',
  },
} as const;

export default function TrayMenu({ initialStatePromise }: TrayMenuProps) {
  const [data, setData] = useState<MenuData>();
  const [open, setOpen] = useState<string>();
  const [query, setQuery] = useState('');
  const searchInputRef = useRef<HTMLInputElement>(null);
  const [rates, setRates] = useState<{ down: number; up: number }>({ down: 0, up: 0 });
  const [history, setHistory] = useState<number[]>(() => new Array(SPARK_POINTS).fill(0));
  const menu = useRef<HTMLElement>(null);
  const inner = useRef<HTMLDivElement>(null);
  const lastReportedHeight = useRef<number>(0);

  useEffect(() => {
    let mounted = true;
    let receivedUpdate = false;
    const windowHandle = getCurrentWebviewWindow();
    const menuSub = windowHandle.listen<MenuData>('tray://menu', ({ payload }) => {
      receivedUpdate = true;
      if (mounted) setData(payload);
    });
    const trafficSub = windowHandle.listen<TrafficPayload>('runtime://traffic', ({ payload }) => {
      if (!mounted) return;
      const down = (payload.proxyDown ?? 0) + (payload.directDown ?? 0);
      const up = (payload.proxyUp ?? 0) + (payload.directUp ?? 0);
      setRates({ down, up });
      setHistory(prev => [...prev.slice(-(SPARK_POINTS - 1)), down + up]);
    });
    const fetchInitial = initialStatePromise
      ? initialStatePromise.then(value => value ?? invoke<MenuData>('tray_menu_state'))
      : invoke<MenuData>('tray_menu_state');
    void fetchInitial.then(value => {
      if (mounted && !receivedUpdate) setData(value);
    }).catch(console.error);
    const focus = () => menu.current?.focus({ preventScroll: true });
    const blur = () => {
      setOpen(undefined);
      setQuery('');
      if (menu.current) menu.current.scrollTop = 0;
    };
    window.addEventListener('focus', focus);
    window.addEventListener('blur', blur);
    const contextMenu = (event: MouseEvent) => event.preventDefault();
    window.addEventListener('contextmenu', contextMenu);
    return () => {
      mounted = false;
      void menuSub.then(unlisten => unlisten()).catch(() => {});
      void trafficSub.then(unlisten => unlisten()).catch(() => {});
      window.removeEventListener('focus', focus);
      window.removeEventListener('blur', blur);
      window.removeEventListener('contextmenu', contextMenu);
    };
  }, [initialStatePromise]);

  const { theme, nightMode, textSize, language } = data ?? {};
  useLayoutEffect(() => {
    if (!theme || !nightMode || !textSize || !language) return;
    return watchTheme({ theme, nightMode, textSize, language }, mode => {
      void getCurrentWebviewWindow().setTheme(mode).catch(() => {});
    });
  }, [theme, nightMode, textSize, language]);

  const shapeKey = data?.groups.map(group => `${group.length}`).join(',') ?? '';
  useLayoutEffect(() => {
    if (!data) return;
    let cancelled = false;
    const frame = requestAnimationFrame(() => {
      if (cancelled) return;
      const contentHeight = inner.current?.getBoundingClientRect().height ?? 0;
      const style = menu.current && getComputedStyle(menu.current);
      const padding = style ? parseFloat(style.paddingTop) + parseFloat(style.paddingBottom) : 0;
      const measured = contentHeight > 0 ? Math.ceil(contentHeight + padding) : undefined;
      if (measured && measured === lastReportedHeight.current) return;
      if (measured) lastReportedHeight.current = measured;
      void invoke('tray_menu_ready', { height: measured ?? null }).catch(() => {});
    });
    return () => {
      cancelled = true;
      cancelAnimationFrame(frame);
    };
  }, [data, textSize, shapeKey]);

  const execute = (id?: string) => {
    setOpen(undefined);
    setQuery('');
    void invoke('tray_menu_action', { id: id ?? null }).catch(console.error);
  };

  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    if (event.defaultPrevented || event.nativeEvent.isComposing) return;
    if (event.key === 'Escape') {
      if (open) setOpen(undefined);
      else execute();
      return;
    }
    if (open || !['ArrowUp', 'ArrowDown', 'Home', 'End'].includes(event.key)) return;
    const buttons = Array.from(menu.current?.querySelectorAll<HTMLButtonElement>('button:not(:disabled)') ?? []);
    if (!buttons.length) return;
    const index = buttons.findIndex(button => button === event.target);
    const last = buttons.length - 1;
    const target = event.key === 'Home' ? 0 : event.key === 'End' ? last :
      event.key === 'ArrowDown' ? (index + 1) % buttons.length : index <= 0 ? last : index - 1;
    buttons[target]?.focus();
    event.preventDefault();
  };

  const copy = uiCopy[language ?? 'zh-CN'] ?? uiCopy['zh-CN'];
  const running = Boolean(data?.running);
  const t = i18n.getFixedT(language ?? 'zh-CN');
  const engine = enginePresentation(t, data);
  const standaloneDegraded = !running && data?.appLockStandalone === true && data?.appLockInterceptActive === false;
  const standalone = !running && data?.appLockStandalone === true && !standaloneDegraded;
  const noNodes = data?.nodes?.length === 0;
  const coreUnavailable = !running && !noNodes && data?.coreReady === false;
  const powerLabel = running ? copy.stop : noNodes ? t('trayCoreNoNodes') : coreUnavailable ? copy.unavailable : copy.start;
  const proxyAuto = findEntry(data?.groups, 'proxy-auto');
  const systemProxyOn = data?.systemProxyEnabled ?? Boolean(proxyAuto?.checked);
  const tunOn = Boolean(data?.tunEnabled);
  const isAdmin = Boolean(data?.isAdmin);
  const routes = findEntry(data?.groups, 'routes');
  const groups = findEntry(data?.groups, 'groups');
  const activeGroupId = groups?.items.find(item => item.checked)?.id ?? 'group:';
  const filteredNodes = useMemo(() => {
    const nodes = data?.nodes ?? [];
    const term = query.trim().toLowerCase();
    if (term) {
      return nodes.filter(node =>
        `${node.name} ${node.protocol}`.toLowerCase().includes(term)
      );
    }
    if (activeGroupId === 'group:') return nodes;
    return nodes.filter(node => node.groupId === activeGroupId);
  }, [data?.nodes, activeGroupId, query]);

  const profiles = findEntry(data?.groups, 'profiles');
  const paste = findEntry(data?.groups, 'paste');
  const scan = findEntry(data?.groups, 'scan');
  const refreshDirect = findEntry(data?.groups, 'refresh-direct');
  const refreshProxy = findEntry(data?.groups, 'refresh-proxy');
  const terminal = findEntry(data?.groups, 'terminal');
  const settings = findEntry(data?.groups, 'settings');
  const exit = findEntry(data?.groups, 'exit');
  const ball = settings?.items.find(item => item.id === 'floating-ball');
  const activeNode = data?.activeNodeName || (profiles?.current ?? '—');
  const routeOverflow = routes?.items.slice(3).find(item => item.checked);
  const latency = data?.activeLatencyMs;

  const renderPicker = (entry: Entry | undefined, keyLabel: string, compact = false) => {
    if (!entry) return null;
    return (
      <Dropdown.Root
        key={entry.id}
        modal={false}
        open={open === entry.id}
        onOpenChange={value => setOpen(value ? entry.id : undefined)}
      >
        <Dropdown.Trigger className={compact ? 'tray-more' : 'tray-pill-sel'} disabled={!entry.enabled}
          aria-label={compact ? keyLabel : undefined} title={entry.current ?? keyLabel} aria-pressed={compact ? !!routeOverflow : undefined}>
          {compact ? (
            <span className="tray-pill-right">
              <ChevronDown size={13} aria-hidden="true" />
            </span>
          ) : (
            <>
              <span className="tray-pill-head">
                <span className="tray-pill-key">{keyLabel}</span>
                <ChevronDown size={12} aria-hidden="true" />
              </span>
              <strong className="tray-pill-val" title={entry.current ?? undefined}>{entry.current ?? '—'}</strong>
            </>
          )}
        </Dropdown.Trigger>
        <Dropdown.Portal>
          <Dropdown.Content align="start" sideOffset={4} collisionPadding={8} className="tray-choices">
            <Dropdown.RadioGroup value={entry.items.find(item => item.checked)?.id}>
              {entry.items.map(item => item.checked !== null ? (
                <Dropdown.RadioItem key={item.id} value={item.id} className="tray-choice" disabled={!item.enabled} onSelect={() => execute(item.id)}>
                  <span className="tray-mark"><Dropdown.ItemIndicator><Check size={14} /></Dropdown.ItemIndicator></span>
                  <span title={item.label}>{item.label}</span>
                </Dropdown.RadioItem>
              ) : (
                <Dropdown.Item key={item.id} className="tray-choice" disabled={!item.enabled} onSelect={() => execute(item.id)}>
                  <span className="tray-mark" aria-hidden="true" />
                  <span title={item.label}>{item.label}</span>
                </Dropdown.Item>
              ))}
            </Dropdown.RadioGroup>
          </Dropdown.Content>
        </Dropdown.Portal>
      </Dropdown.Root>
    );
  };

  const renderSubmenu = (entry: Entry | undefined, icon: React.ReactNode, fallbackLabel: string) => {
    if (!entry) return null;
    return (
      <Dropdown.Root
        key={entry.id}
        modal={false}
        open={open === entry.id}
        onOpenChange={value => setOpen(value ? entry.id : undefined)}
      >
        <Dropdown.Trigger className={entry.id === 'terminal' ? 'tray-tile-btn' : 'tray-icon'}
          disabled={!entry.enabled} title={entry.label || fallbackLabel} aria-label={fallbackLabel}>
          {icon}
          {entry.id === 'terminal' && <span>{fallbackLabel}</span>}
        </Dropdown.Trigger>
        <Dropdown.Portal>
          <Dropdown.Content align="start" sideOffset={4} collisionPadding={8} className="tray-choices">
            {entry.items.map(item => (
              <Dropdown.Item key={item.id} className="tray-choice" disabled={!item.enabled} onSelect={() => execute(item.id)}>
                <span className="tray-mark" aria-hidden="true">{item.checked && <Check size={14} />}</span>
                <span title={item.label}>{item.label}</span>
              </Dropdown.Item>
            ))}
          </Dropdown.Content>
        </Dropdown.Portal>
      </Dropdown.Root>
    );
  };

  return (
    <nav className="tray-menu" aria-label="IceDesk" ref={menu} tabIndex={-1} onKeyDown={onKeyDown}>
      <div className="tray-bento" ref={inner}>
        <section className="tray-telemetry">
          <div className="tray-hero">
            <i className={running || standalone ? 'is-on' : ''} aria-hidden="true" />
            <strong title={activeNode}>{activeNode}</strong>
            {latency != null && (
              <span
                className={latencyBadgeClass(latency) + (!running ? ' is-cached' : '')}
                title={!running ? `${t('cachedValue')} · ${latency <= 0 ? copy.timeout : `${latency}ms`}` : undefined}
              >{latency <= 0 ? copy.timeout : `${latency}ms`}</span>
            )}
            <button className="tray-power" aria-pressed={running} disabled={!data}
              aria-disabled={coreUnavailable || undefined} title={powerLabel} aria-label={powerLabel}
              onClick={() => { if (!coreUnavailable) execute(!running && noNodes ? 'open-main' : 'core-toggle'); }}>
              <Power size={16} />
            </button>
          </div>
          <div className="tray-sub">
            <span className="tray-engine" tabIndex={0} aria-label={engine.detail} title={engine.detail}>
              <span>{running ? [engine.label, data?.activeProtocol].filter(Boolean).join(' · ') : standalone ? t('standaloneRunning') : standaloneDegraded ? t('lockInactive') : copy.stopped}</span>
              {engine.bridge && <span className="tray-bridge-badge" role="img" aria-label={[engine.bridge.label, engine.bridge.version].filter(Boolean).join(' · ')}><GitMerge size={10} aria-hidden="true" /></span>}
            </span>
            <span className="tray-rates">
              <b>↓ {formatRateCompact(running ? rates.down : 0)}</b> ↑ {formatRateCompact(running ? rates.up : 0)}
            </span>
          </div>
          <Sparkline samples={running ? history : []} />
        </section>

        {routes && (
          <div className="tray-routes" role="group" aria-label={copy.route}>
            {routes.items.slice(0, 3).map(item => {
              const label = language === 'en' && item.label === t('routeBypassChina') ? 'Bypass CN' : item.label;
              return <button key={item.id} disabled={!routes.enabled || !item.enabled} aria-pressed={!!item.checked}
                title={item.label} aria-label={item.label} onClick={() => execute(item.id)}>{label}</button>;
            })}
            {routes.items.length > 3 && renderPicker(routes, routeOverflow?.label ?? copy.route, true)}
          </div>
        )}

        <div className="tray-toggle-grid">
          <button
            type="button"
            className={'tray-toggle-card' + (systemProxyOn ? ' is-on' : '')}
            aria-pressed={systemProxyOn}
            disabled={!running && !systemProxyOn}
            onClick={() => execute('proxy-toggle')}
          >
            <span>{copy.systemProxy}</span>
            <span className="tray-mini-switch" aria-hidden="true" />
          </button>
          <button
            type="button"
            className={'tray-toggle-card' + (tunOn ? ' is-on' : '')}
            aria-pressed={tunOn}
            title={!tunOn && !isAdmin ? copy.tunElevateHint : copy.tun}
            onClick={() => execute('tun-toggle')}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
              {copy.tun}
              {!tunOn && !isAdmin && <ShieldAlert size={11} style={{ opacity: 0.7 }} aria-hidden="true" />}
            </span>
            <span className="tray-mini-switch" aria-hidden="true" />
          </button>
        </div>

        <div className="tray-stack">
          {renderPicker(groups, copy.group)}
          {data?.nodes ? (
            <Dropdown.Root
              modal={false}
              open={open === 'nodes'}
              onOpenChange={value => {
                setOpen(value ? 'nodes' : undefined);
                if (!value) setQuery('');
                else requestAnimationFrame(() => searchInputRef.current?.focus());
              }}
            >
              <Dropdown.Trigger className="tray-pill-sel" disabled={!data.nodes.length && !profiles?.enabled}>
                <span className="tray-pill-head">
                  <span className="tray-pill-key">{copy.node}</span>
                  <ChevronDown size={12} aria-hidden="true" />
                </span>
                <strong className="tray-pill-val" title={activeNode}>{activeNode}</strong>
              </Dropdown.Trigger>
              <Dropdown.Portal>
                <Dropdown.Content
                  align="start"
                  sideOffset={4}
                  collisionPadding={8}
                  className="tray-choices tray-node-popover"
                >
                  <div className="tray-node-search">
                    <Search size={13} aria-hidden="true" />
                    <input
                      ref={searchInputRef}
                      type="search"
                      aria-label={copy.search}
                      placeholder={copy.search}
                      value={query}
                      onChange={event => setQuery(event.target.value)}
                      onKeyDown={event => {
                        if (event.nativeEvent.isComposing) return event.stopPropagation();
                        if (event.key === 'Escape') {
                          setOpen(undefined);
                          setQuery('');
                          return;
                        }
                        if (event.key === 'ArrowDown') {
                          event.preventDefault();
                          event.currentTarget.closest('.tray-node-popover')
                            ?.querySelector<HTMLElement>('.tray-node-item:not([data-disabled])')?.focus();
                        }
                        if (event.key === 'Enter' && data.coreReady) {
                          const first = filteredNodes[0];
                          if (first) {
                            event.preventDefault();
                            execute(first.id);
                            return;
                          }
                        }
                        event.stopPropagation();
                      }}
                    />
                  </div>
                  {!data.coreReady && <div className="tray-node-hint">{copy.unavailable}</div>}
                  <div className="tray-node-scroll">
                    {filteredNodes.length === 0 && <div className="tray-node-empty">{copy.empty}</div>}
                    {filteredNodes.map(node => (
                      <Dropdown.Item
                        key={node.id}
                        className="tray-choice tray-node-item"
                        disabled={!data.coreReady}
                        onSelect={() => execute(node.id)}
                      >
                        <span className="tray-mark" aria-hidden="true">{node.selected && <Check size={14} />}</span>
                        <span className="tray-node-name" title={node.name}>{node.name}</span>
                        <small className="tray-node-proto">{node.protocol}</small>
                        {node.latencyMs != null && (
                          <span className={latencyBadgeClass(node.latencyMs)}>
                            {node.latencyMs <= 0 ? copy.timeout : `${node.latencyMs}ms`}
                          </span>
                        )}
                      </Dropdown.Item>
                    ))}
                  </div>
                </Dropdown.Content>
              </Dropdown.Portal>
            </Dropdown.Root>
          ) : renderPicker(profiles, copy.node)}
        </div>

        <div className="tray-tile-row">
          <button type="button" className="tray-tile-btn" disabled={!paste?.enabled} onClick={() => execute('paste')}>
            <ClipboardPaste size={15} aria-hidden="true" />
            <span>{copy.import}</span>
          </button>
          <button type="button" className="tray-tile-btn" disabled={!scan?.enabled} onClick={() => execute('scan')}>
            <ScanQrCode size={15} aria-hidden="true" />
            <span>{copy.scan}</span>
          </button>
          <Dropdown.Root
            modal={false}
            open={open === 'refresh-menu'}
            onOpenChange={value => setOpen(value ? 'refresh-menu' : undefined)}
          >
            <Dropdown.Trigger
              className="tray-tile-btn"
              disabled={!refreshDirect?.enabled && !refreshProxy?.enabled}
            >
              <RefreshCcw size={15} aria-hidden="true" />
              <span>{copy.update}</span>
            </Dropdown.Trigger>
            <Dropdown.Portal>
              <Dropdown.Content align="end" sideOffset={4} collisionPadding={8} className="tray-choices">
                {refreshDirect && (
                  <Dropdown.Item className="tray-choice" disabled={!refreshDirect.enabled} onSelect={() => execute(refreshDirect.id)}>
                    <span className="tray-mark" aria-hidden="true" />
                    <span>{refreshDirect.label}</span>
                  </Dropdown.Item>
                )}
                {refreshProxy && (
                  <Dropdown.Item className="tray-choice" disabled={!refreshProxy.enabled} onSelect={() => execute(refreshProxy.id)}>
                    <span className="tray-mark" aria-hidden="true" />
                    <span>{refreshProxy.label}</span>
                  </Dropdown.Item>
                )}
              </Dropdown.Content>
            </Dropdown.Portal>
          </Dropdown.Root>
          {renderSubmenu(terminal, <Terminal size={15} aria-hidden="true" />, copy.terminal)}
        </div>

        <div className="tray-actions">
          <button className="tray-main" onClick={() => execute('open-main')}>
            <ExternalLink size={14} />
            <span>{copy.openMain}</span>
          </button>
          <button className="tray-icon" title={ball?.label || copy.ball} aria-label={copy.ball}
            aria-pressed={!!ball?.checked} disabled={!ball?.enabled} onClick={() => execute('floating-ball')}>
            <CircleDot size={16} />
          </button>
          {renderSubmenu(settings, <Settings2 size={16} aria-hidden="true" />, copy.settings)}
          <button className="tray-icon is-danger" title={exit?.label || copy.exit} aria-label={copy.exit}
            onClick={() => execute(exit?.id ?? 'exit')}>
            <LogOut size={16} />
          </button>
        </div>
      </div>
    </nav>
  );
}

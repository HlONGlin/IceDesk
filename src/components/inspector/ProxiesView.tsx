import { useVirtualizer } from '@tanstack/react-virtual';
import { Network, RefreshCcw, Zap } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { latencyTone } from '../../lib/format';
import { latencyOrder } from '../../lib/profiles';
import { desktop } from '../../lib/tauri';
import { attempt } from '../../stores/workspace';
import type { ClashProxy } from '../../types/ipc';
import type { RoutingMode } from '../../types/models';
import { Button, ContextMenu, Empty, IceSwitch, IconButton } from '../ui';

const modes: Record<RoutingMode, string> = { RULE: 'rule', GLOBAL: 'global', DIRECT: 'direct' };

function sameProxies(a: Record<string, ClashProxy>, b: Record<string, ClashProxy>) {
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  for (const key of keysA) {
    const left = a[key];
    const right = b[key];
    if (!left || !right || left.now !== right.now || left.type !== right.type) return false;
    const leftAll = left.all;
    const rightAll = right.all;
    if ((leftAll?.length ?? 0) !== (rightAll?.length ?? 0)) return false;
    if (left.history?.at(-1)?.delay !== right.history?.at(-1)?.delay) return false;
  }
  return true;
}

export default function ProxiesView({ running }: { running: boolean }) {
  const { t } = useTranslation();
  const [proxies, setProxies] = useState<Record<string, ClashProxy>>({});
  const [mode, setMode] = useState<RoutingMode>('RULE');
  const [sort, setSort] = useState('original');
  const [group, setGroup] = useState('');
  const [auto, setAuto] = useState(true);
  const [delays, setDelays] = useState<Record<string, number>>({});
  const [columns, setColumns] = useState(3);
  const scrollRef = useRef<HTMLDivElement>(null);
  const contextProxyRef = useRef<string | undefined>(undefined);
  const refresh = useCallback(async () => {
    const [data, currentMode] = await Promise.all([desktop.proxies(), desktop.clashMode()]);
    setProxies(current => sameProxies(current, data.proxies) ? current : data.proxies);
    setMode(current => current === currentMode ? current : currentMode);
  }, []);
  useEffect(() => {
    if (!running) { setProxies({}); setDelays({}); return; }
    void attempt(refresh, false);
    if (auto) {
      const interval = setInterval(() => { if (!document.hidden) void refresh().catch(() => {}); }, 3500);
      return () => clearInterval(interval);
    }
  }, [running, auto, refresh]);
  const groups = useMemo(() => Object.values(proxies).filter(proxy => proxy.all?.length), [proxies]);
  const selected = useMemo(
    () => groups.find(proxy => proxy.name === group) ?? groups.find(proxy => proxy.name === 'PROXY') ?? groups[0],
    [groups, group],
  );
  const delay = useCallback((name: string) => delays[name] ?? proxies[name]?.history?.at(-1)?.delay, [delays, proxies]);
  const list = useMemo(() => {
    const items = [...(selected?.all ?? [])];
    if (sort === 'name') items.sort((a, b) => a.localeCompare(b));
    if (sort === 'latency') items.sort((a, b) => latencyOrder(delay(a)) - latencyOrder(delay(b)));
    return items;
  }, [selected?.all, sort, delay]);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const updateCols = () => {
      const width = el.clientWidth;
      if (width <= 0) return;
      const minCard = width <= 520 ? 150 : 176;
      const next = Math.max(1, Math.floor((width - 20 + 8) / (minCard + 8)));
      setColumns(current => current === next ? current : next);
    };
    updateCols();
    const observer = new ResizeObserver(updateCols);
    observer.observe(el);
    return () => observer.disconnect();
  }, [running, selected?.name]);

  const rowCount = Math.ceil(list.length / columns);
  const virtualizer = useVirtualizer({
    count: rowCount,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 62,
    overscan: 4,
  });

  return <div className="inspector-body">
    <div className="inspector-toolbar">
      <select className="field-control" aria-label={t('proxyMode')} disabled={!running} value={mode} onChange={event => {
        const value = event.target.value as RoutingMode;
        const previous = mode;
        setMode(value);
        void attempt(async () => {
          try { await desktop.setClashMode(value); }
          catch (error) { setMode(previous); throw error; }
        });
      }}>{Object.entries(modes).map(([value, label]) => <option key={value} value={value}>{t(label)}</option>)}</select>
      <select className="field-control" aria-label={t('sort')} value={sort} onChange={event => setSort(event.target.value)}>{['original', 'name', 'latency'].map(item => <option key={item} value={item}>{t(item)}</option>)}</select>
      <IconButton label={t('refresh')} disabled={!running} onClick={() => void attempt(refresh)}><RefreshCcw size={15} /></IconButton>
      <IconButton label={t('testGroup')} disabled={!running || !selected} onClick={() => { if (selected) void attempt(async () => { const result = await desktop.testProxyGroup(selected.name); setDelays(current => ({ ...current, ...Object.fromEntries(list.map(name => [name, result[name] || -1])) })); }); }}><Zap size={15} /></IconButton>
      <IceSwitch checked={auto} label={t('autoRefresh')} onChange={setAuto} />
    </div>
    {!selected || !running ? <Empty icon={<Network size={24} />} title={t('noProxies')} /> : <div className="proxies-layout">
      <div className="proxy-groups">{groups.map(item => <Button key={item.name} aria-pressed={selected.name === item.name} className="proxy-group" onClick={() => setGroup(item.name)}><strong>{item.name}</strong><span>{item.type}{item.now && ' · ' + item.now}</span></Button>)}</div>
      <ContextMenu actions={() => {
        const name = contextProxyRef.current;
        if (!name) return [];
        return [{ label: t('realDelay'), run: () => void attempt(async () => { const response = await desktop.testProxy(name); setDelays(current => ({ ...current, [name]: response.delay || -1 })); }) }];
      }}>
        <div ref={scrollRef} className="proxy-list proxy-list-virtual" onContextMenuCapture={event => {
          const btn = (event.target as HTMLElement | null)?.closest<HTMLElement>('[data-proxy-name]');
          contextProxyRef.current = btn?.dataset.proxyName;
          if (!contextProxyRef.current) event.stopPropagation();
        }}>
          <div style={{ height: virtualizer.getTotalSize(), position: 'relative', width: '100%' }}>
            {virtualizer.getVirtualItems().map(virtualRow => {
              const start = virtualRow.index * columns;
              const slice = list.slice(start, start + columns);
              return (
                <div
                  key={virtualRow.key}
                  style={{
                    position: 'absolute',
                    top: 0,
                    left: 0,
                    width: '100%',
                    transform: `translateY(${virtualRow.start}px)`,
                    display: 'grid',
                    gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))`,
                    gap: '8px',
                    paddingBottom: '8px',
                  }}
                >
                  {slice.map(name => {
                    const ms = delay(name);
                    return <Button key={name} data-proxy-name={name} aria-pressed={selected.now === name} className="proxy-node" onClick={() => {
                      const groupName = selected.name;
                      const previousNow = selected.now;
                      setProxies(current => current[groupName] ? { ...current, [groupName]: { ...current[groupName], now: name } } : current);
                      void attempt(async () => {
                        try { await desktop.selectProxy(groupName, name); await refresh(); }
                        catch (error) { setProxies(current => current[groupName] ? { ...current, [groupName]: { ...current[groupName], now: previousNow } } : current); throw error; }
                      });
                    }}>
                      <strong title={name}>{name}</strong><span>{proxies[name]?.type ?? '—'}<span className={'latency ' + latencyTone(ms)}>{ms == null ? '—' : ms <= 0 ? t('timedOut') : ms + ' ms'}</span></span>
                    </Button>;
                  })}
                </div>
              );
            })}
          </div>
        </div>
      </ContextMenu>
    </div>}
  </div>;
}

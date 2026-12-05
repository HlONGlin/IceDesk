import { Network, RefreshCcw, Zap } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { latencyTone } from '../../lib/format';
import { latencyOrder } from '../../lib/profiles';
import { desktop } from '../../lib/tauri';
import { attempt } from '../../stores/workspace';
import type { ClashProxy } from '../../types/ipc';
import type { RoutingMode } from '../../types/models';
import { Button, ContextMenu, Empty, IceSwitch, IconButton } from '../ui';

const modes: Record<RoutingMode, string> = { RULE: 'rule', GLOBAL: 'global', DIRECT: 'direct' };

export default function ProxiesView({ running }: { running: boolean }) {
  const { t } = useTranslation();
  const [proxies, setProxies] = useState<Record<string, ClashProxy>>({});
  const [mode, setMode] = useState<RoutingMode>('RULE');
  const [sort, setSort] = useState('original');
  const [group, setGroup] = useState('');
  const [auto, setAuto] = useState(true);
  const [delays, setDelays] = useState<Record<string, number>>({});
  const contextProxyRef = useRef<string | undefined>(undefined);
  const refresh = useCallback(async () => {
    const [data, currentMode] = await Promise.all([desktop.proxies(), desktop.clashMode()]);
    setProxies(data.proxies);
    setMode(currentMode);
  }, []);
  useEffect(() => {
    if (!running) { setProxies({}); setDelays({}); return; }
    void attempt(refresh, false);
    if (auto) {
      const interval = setInterval(() => { if (!document.hidden) void refresh().catch(() => {}); }, 3500);
      return () => clearInterval(interval);
    }
  }, [running, auto, refresh]);
  const groups = Object.values(proxies).filter(proxy => proxy.all?.length);
  const selected = groups.find(proxy => proxy.name === group) ?? groups.find(proxy => proxy.name === 'PROXY') ?? groups[0];
  const list = [...(selected?.all ?? [])];
  const delay = (name: string) => delays[name] ?? proxies[name]?.history?.at(-1)?.delay;
  if (sort === 'name') list.sort((a, b) => a.localeCompare(b));
  if (sort === 'latency') list.sort((a, b) => latencyOrder(delay(a)) - latencyOrder(delay(b)));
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
        <div className="proxy-list" onContextMenuCapture={event => {
          const btn = (event.target as HTMLElement | null)?.closest<HTMLElement>('[data-proxy-name]');
          contextProxyRef.current = btn?.dataset.proxyName;
          if (!contextProxyRef.current) event.stopPropagation();
        }}>{list.map(name => {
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
        })}</div>
      </ContextMenu>
    </div>}
  </div>;
}

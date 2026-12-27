import { useVirtualizer } from '@tanstack/react-virtual';
import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { Cable, ChevronsLeftRight, Search } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { bytes } from '../../lib/format';
import { desktop } from '../../lib/tauri';
import { copy } from '../../lib/workspaceActions';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { Bootstrap, ClashConnection } from '../../types/ipc';
import type { AppLockAction, AppLockRule, RouteAction, RoutingRule } from '../../types/models';
import { Button, ContextMenu, Empty, IceSwitch, IconButton } from '../ui';

// Keep saves ordered even if the inspector is remounted between clicks.
let lockQueue = Promise.resolve();
function enqueueLock(save: () => Promise<void>) {
  lockQueue = lockQueue.then(() => attempt(save));
}

const columns = ['host', 'chain', 'rule', 'network', 'inbound', 'process', 'bytes', 'duration'];
const columnWidths = [195, 160, 150, 65, 85, 195, 135, 72];
const rowHeight = 32;
const emptyConnections: ClashConnection[] = [];

function connectionCells(row: ClashConnection, now: number) {
  const m = row.metadata;
  const host = m.host || m.destinationIP || '';
  const address = (host.includes(':') ? '[' + host + ']' : host) + (m.destinationPort ? ':' + m.destinationPort : '');
  const duration = Math.max(0, Math.floor((now - Date.parse(row.start)) / 1000));
  return [address || '—', row.chains.join(' → '), [row.rule, row.rulePayload].filter(Boolean).join(' · '), m.network, m.type,
    m.process || m.processPath || '—', '↑ ' + bytes(row.upload) + ' ↓ ' + bytes(row.download), Number.isFinite(duration) ? duration + ' s' : '—'] as const;
}

function fitConnectionColumns(table: HTMLDivElement, headers: readonly string[], rows: ClashConnection[]) {
  const canvas = document.createElement('canvas').getContext('2d');
  if (!canvas) return columnWidths;
  const style = getComputedStyle(table);
  const headerFont = '500 ' + style.fontSize + ' ' + style.fontFamily;
  const bodyFont = style.fontSize + ' ' + style.fontFamily;
  const addressFont = '500 ' + style.fontSize + ' ' + style.getPropertyValue('--ice-mono').trim();
  const padding = 20;
  const now = Date.now();
  const formattedRows = rows.map(row => connectionCells(row, now));
  return headers.map((label, index) => {
    canvas.font = headerFont;
    let width = canvas.measureText(label).width;
    canvas.font = index === 0 ? addressFont : bodyFont;
    const values = new Set(formattedRows.map(cells => cells[index] ?? ''));
    for (const value of values) width = Math.max(width, canvas.measureText(value).width);
    return Math.ceil(width + padding);
  });
}

export default function ConnectionsView({ data, running }: { data: Bootstrap; running: boolean }) {
  const { t } = useTranslation();
  const snapshot = useWorkspace(state => state.connections);
  const [auto, setAuto] = useState(true);
  const [term, setTerm] = useState('');
  const [fittedWidths, setFittedWidths] = useState<number[]>();
  const [selection, setSelection] = useState<ClashConnection>();
  const scroll = useRef<HTMLDivElement>(null);
  const table = useRef<HTMLDivElement>(null);
  const contextRowRef = useRef<ClashConnection | undefined>(undefined);
  useEffect(() => {
    if (!running || !auto) return;
    const syncVisibility = () => {
      void attempt(() => desktop.showConnections(!document.hidden), false);
    };
    syncVisibility();
    document.addEventListener('visibilitychange', syncVisibility);
    return () => {
      document.removeEventListener('visibilitychange', syncVisibility);
      void desktop.showConnections(false).catch(() => {});
    };
  }, [auto, running]);
  const list = running ? snapshot?.connections ?? emptyConnections : emptyConnections;
  const query = useDeferredValue(term.trim().toLowerCase());
  const filtered = useMemo(() => query ? list.filter(row =>
    [row.metadata.host, row.metadata.destinationIP, row.metadata.process, row.metadata.processPath, row.rule, row.rulePayload].some(value => value?.toLowerCase().includes(query))
  ) : list, [list, query]);
  const getItemKey = useCallback((index: number) => filtered[index]?.id ?? index, [filtered]);
  const virtualizer = useVirtualizer({ count: filtered.length, getScrollElement: () => scroll.current, estimateSize: () => rowHeight, scrollMargin: rowHeight, getItemKey, overscan: 6 });
  const virtualRows = virtualizer.getVirtualItems();
  const headers = columns.map(key => t(key));
  const tableStyle = useMemo(() => {
    const widths = fittedWidths ?? columnWidths;
    return {
      minWidth: widths.reduce((total, width) => total + width, 0),
      '--connection-columns': widths.map(width => 'minmax(' + width + 'px, ' + width + 'fr)').join(' '),
    } as CSSProperties;
  }, [fittedWidths]);
  const now = Date.now();
  const addRule = async (row: ClashConnection, action: RouteAction) => {
    const host = row.metadata.host;
    const ip = row.metadata.destinationIP;
    if (!host && !ip) return;
    const state = useWorkspace.getState();
    const settings = state.data?.desktopSettings ?? data.desktopSettings;
    const rule: RoutingRule = { id: crypto.randomUUID(), name: host || ip || '', enabled: true, action, domains: host ? ['full:' + host] : [], ips: !host && ip ? [ip] : [], port: '', source: [], sourcePort: '', network: '', protocols: [] };
    state.setSnapshot(await desktop.saveRouting(settings.routingProfiles.map(profile => profile.id === settings.activeRoutingProfileId ? { ...profile, rules: [rule, ...profile.rules] } : profile)));
    state.toast({ level: 'success', title: 'saved' });
  };
  const lockAppFromConnection = async (row: ClashConnection, action: AppLockAction) => {
    const processPath = row.metadata.processPath?.trim();
    const processName = row.metadata.process?.trim();
    if (!processPath && !processName) return;
    const state = useWorkspace.getState();
    const settings = state.data?.desktopSettings ?? data.desktopSettings;
    const matchKind = processPath ? 'PROCESS_PATH' as const : 'PROCESS_NAME' as const;
    const target = (processPath || processName)!;
    const key = matchKind + ':' + target.replace(/\//g, '\\').toLowerCase();
    const existing = settings.appLocks ?? [];
    const baseName = processName || target.split(/[\\/]/).pop() || target;
    const friendly = baseName.replace(/\.exe$/i, '');
    const matched = existing.find(item => (item.matchKind + ':' + item.target.replace(/\//g, '\\').toLowerCase()) === key);
    const nextRules: AppLockRule[] = matched
      ? existing.map(item => item.id === matched.id ? { ...item, enabled: true, action, outboundTargetId: action === 'PROXY' ? item.outboundTargetId : null } : item)
      : [{
          id: crypto.randomUUID(),
          name: friendly,
          enabled: true,
          matchKind,
          target,
          processName: baseName,
          action,
          outboundTargetId: null,
          includeChildren: false,
        }, ...existing];
    const wasDisabled = settings.appLocksEnabled === false;
    const result = await desktop.saveAppLocks(
      true,
      settings.appLockCloseConnections ?? true,
      settings.appLockStrictUnknown ?? false,
      nextRules,
    );
    state.setSnapshot(result.snapshot);
    const detailParts = [
      !processPath ? t('lockNameWarning') : '',
      wasDisabled ? t('appLockMasterAutoEnabled') : '',
      result.closedConnections > 0 ? t('appLockClosedConns', { count: result.closedConnections }) : '',
      (result.remainingConnections ?? 0) > 0 ? t('appLockRemainingConns', { count: result.remainingConnections }) : '',
    ].filter(Boolean);
    state.toast({
      level: !processPath || (result.remainingConnections ?? 0) > 0 ? 'warning' : 'success',
      title: action === 'PROXY'
        ? t('appLockLockedProxyToast', { name: friendly })
        : action === 'BLOCK'
          ? t('appLockLockedBlockToast', { name: friendly })
          : t('appLockLockedDirectToast', { name: friendly }),
      detail: detailParts.length ? detailParts.join(' · ') : undefined,
    });
  };
  return <div className="inspector-body">
    <div className="inspector-toolbar">
      <label className="searchbox"><Search size={14} /><input type="search" aria-label={t('searchConnections')} placeholder={t('searchConnections')} value={term} onChange={event => setTerm(event.target.value)} /></label>
      <IconButton label={t('fit')} aria-pressed={Boolean(fittedWidths)} disabled={!filtered.length && !fittedWidths} onClick={() => {
        if (fittedWidths) setFittedWidths(undefined);
        else if (table.current) setFittedWidths(fitConnectionColumns(table.current, headers, filtered));
      }}><ChevronsLeftRight size={15} /></IconButton>
      <Button disabled={!list.length} onClick={() => useWorkspace.getState().open({ name: 'confirm', text: t('disconnectAll') + '?', confirm: desktop.disconnectAll })}>{t('disconnectAll')}</Button>
      <IceSwitch checked={auto} label={t('autoRefresh')} onChange={setAuto} />
    </div>
    <div className="connections-summary"><span>{t('connections')} · {list.length}</span><span>↑ {bytes(snapshot?.uploadTotal)}</span><span>↓ {bytes(snapshot?.downloadTotal)}</span></div>
    {!filtered.length ? <Empty icon={<Cable size={24} />} title={t(query && list.length ? 'noResults' : 'noConnections')} /> : <ContextMenu actions={() => {
      const row = contextRowRef.current;
      if (!row) return [];
      const host = row.metadata.host || row.metadata.destinationIP || '';
      const hasProcess = Boolean(row.metadata.processPath?.trim() || row.metadata.process?.trim());
      return [
        { label: t('disconnect'), run: () => void attempt(() => desktop.disconnect(row.id)) },
        { label: t('copyHost'), disabled: !host, run: () => void attempt(() => copy(host)) },
        { label: t('addRule'), disabled: !host, children: ([['DIRECT', 'direct'], ['PROXY', 'proxy'], ['BLOCK', 'block']] as const).map(([action, label]) => ({ label: t(label), run: () => void attempt(() => addRule(row, action)) })) },
        { label: t('appLockThisApp'), disabled: !hasProcess, children: ([['PROXY', 'appLockProxyOnly'], ['DIRECT', 'appLockDirectOnly'], ['BLOCK', 'appLockBlockOnly']] as const).map(([action, label]) => ({ label: t(label), run: () => enqueueLock(() => lockAppFromConnection(row, action)) })) },
      ];
    }}><div ref={scroll} className="inspector-scroll" onContextMenuCapture={event => {
      const row = (event.target as HTMLElement | null)?.closest<HTMLElement>('[data-conn-id]');
      const id = row?.dataset.connId;
      contextRowRef.current = id ? filtered.find(item => item.id === id) : undefined;
      if (!contextRowRef.current) event.stopPropagation();
    }}>
      <div ref={table} className="inspector-table" role="table" aria-label={t('connections')} aria-rowcount={filtered.length + 1} style={tableStyle}>
        <div className="connection-head" role="rowgroup">
          <div className="connection-grid" role="row" aria-rowindex={1}>
            {headers.map((label, index) => <div key={columns[index]} className="connection-cell" role="columnheader">{label}</div>)}
          </div>
        </div>
        <div className="connection-virtual" role="rowgroup" style={{ height: virtualizer.getTotalSize() }}>
          {virtualRows.map(({ index, start }) => {
            const row = filtered[index];
            if (!row) return null;
            const cells = connectionCells(row, now);
            const selected = selection?.id === row.id;
            return <div key={row.id} className="connection-grid connection-row" role="row" data-conn-id={row.id} data-selected={selected} aria-rowindex={index + 2} style={{ transform: 'translateY(' + (start - rowHeight) + 'px)' }}>
              <div className="connection-cell" role="cell"><button type="button" title={cells[0]} aria-expanded={selected} onClick={() => setSelection(selected ? undefined : row)}>{cells[0]}</button></div>
              {cells.slice(1).map((value, column) => <div key={columns[column + 1]} className="connection-cell" role="cell" title={columns[column + 1] === 'process' ? row.metadata.processPath || value : value}>{value}</div>)}
            </div>;
          })}
        </div>
      </div>
    </div></ContextMenu>}
    {selection && <div className="connection-detail"><Button variant="ghost" onClick={() => setSelection(undefined)}>{t('close')}</Button><dl>{Object.entries(selection.metadata).filter(([, value]) => value != null && value !== '').map(([key, value]) => <div key={key}><dt>{t(key)}</dt><dd>{String(value)}</dd></div>)}</dl></div>}
  </div>;
}

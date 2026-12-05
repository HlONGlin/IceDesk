import { useVirtualizer } from '@tanstack/react-virtual';
import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react';
import { Cable, ChevronsLeftRight, Search } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { bytes } from '../../lib/format';
import { desktop } from '../../lib/tauri';
import { copy } from '../../lib/workspaceActions';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { Bootstrap, ClashConnection } from '../../types/ipc';
import type { RouteAction, RoutingRule } from '../../types/models';
import { Button, ContextMenu, Empty, IceSwitch, IconButton } from '../ui';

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

function fitConnectionColumns(table: HTMLTableElement, rows: ClashConnection[]) {
  const canvas = document.createElement('canvas').getContext('2d');
  const headers = table.tHead?.rows[0]?.cells;
  if (!canvas || !headers) return columnWidths;
  const style = getComputedStyle(table);
  const headerFont = '500 ' + style.fontSize + ' ' + style.fontFamily;
  const bodyFont = style.fontSize + ' ' + style.fontFamily;
  const addressFont = '500 ' + style.fontSize + ' ' + style.getPropertyValue('--ice-mono').trim();
  const padding = 20;
  const now = Date.now();
  const formattedRows = rows.map(row => connectionCells(row, now));
  return Array.from(headers, (cell, index) => {
    canvas.font = headerFont;
    let width = canvas.measureText(cell.textContent ?? '').width;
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
  const table = useRef<HTMLTableElement>(null);
  const contextRowRef = useRef<ClashConnection | undefined>(undefined);
  useEffect(() => {
    if (!running || !auto) return;
    void attempt(() => desktop.showConnections(true), false);
    return () => { void desktop.showConnections(false).catch(() => {}); };
  }, [auto, running]);
  const list = running ? snapshot?.connections ?? emptyConnections : emptyConnections;
  const query = useDeferredValue(term.trim().toLowerCase());
  const filtered = useMemo(() => query ? list.filter(row =>
    [row.metadata.host, row.metadata.destinationIP, row.metadata.process, row.metadata.processPath, row.rule, row.rulePayload].some(value => value?.toLowerCase().includes(query))
  ) : list, [list, query]);
  const getItemKey = useCallback((index: number) => filtered[index]?.id ?? index, [filtered]);
  const virtualizer = useVirtualizer({ count: filtered.length, getScrollElement: () => scroll.current, estimateSize: () => rowHeight, scrollMargin: rowHeight, getItemKey, overscan: 6 });
  const virtualRows = virtualizer.getVirtualItems();
  const before = (virtualRows[0]?.start ?? rowHeight) - rowHeight;
  const after = virtualizer.getTotalSize() - ((virtualRows.at(-1)?.end ?? rowHeight) - rowHeight);
  const widths = fittedWidths ?? columnWidths;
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
  return <div className="inspector-body">
    <div className="inspector-toolbar">
      <label className="searchbox"><Search size={14} /><input type="search" aria-label={t('searchConnections')} placeholder={t('searchConnections')} value={term} onChange={event => setTerm(event.target.value)} /></label>
      <IconButton label={t('fit')} aria-pressed={Boolean(fittedWidths)} disabled={!filtered.length && !fittedWidths} onClick={() => {
        if (fittedWidths) setFittedWidths(undefined);
        else if (table.current) setFittedWidths(fitConnectionColumns(table.current, filtered));
      }}><ChevronsLeftRight size={15} /></IconButton>
      <Button disabled={!list.length} onClick={() => useWorkspace.getState().open({ name: 'confirm', text: t('disconnectAll') + '?', confirm: desktop.disconnectAll })}>{t('disconnectAll')}</Button>
      <IceSwitch checked={auto} label={t('autoRefresh')} onChange={setAuto} />
    </div>
    <div className="connections-summary"><span>{t('connections')} · {list.length}</span><span>↑ {bytes(snapshot?.uploadTotal)}</span><span>↓ {bytes(snapshot?.downloadTotal)}</span></div>
    {!filtered.length ? <Empty icon={<Cable size={24} />} title={t(query && list.length ? 'noResults' : 'noConnections')} /> : <ContextMenu actions={() => {
      const row = contextRowRef.current;
      if (!row) return [];
      const host = row.metadata.host || row.metadata.destinationIP || '';
      return [
        { label: t('disconnect'), run: () => void attempt(() => desktop.disconnect(row.id)) },
        { label: t('copyHost'), disabled: !host, run: () => void attempt(() => copy(host)) },
        { label: t('addRule'), disabled: !host, children: ([['DIRECT', 'direct'], ['PROXY', 'proxy'], ['BLOCK', 'block']] as const).map(([action, label]) => ({ label: t(label), run: () => void attempt(() => addRule(row, action)) })) },
      ];
    }}><div ref={scroll} className="inspector-scroll" onContextMenuCapture={event => {
      const tr = (event.target as HTMLElement | null)?.closest<HTMLElement>('tr[data-conn-id]');
      const id = tr?.dataset.connId;
      contextRowRef.current = id ? filtered.find(item => item.id === id) : undefined;
      if (!contextRowRef.current) event.stopPropagation();
    }}><table ref={table} className="inspector-table" aria-rowcount={filtered.length + 1} style={{ width: widths.reduce((sum, width) => sum + width, 0) }}>
      <colgroup>{widths.map((width, index) => <col key={columns[index]} style={{ width }} />)}</colgroup>
      <thead><tr aria-rowindex={1}>{columns.map(key => <th key={key} scope="col">{t(key)}</th>)}</tr></thead>
      <tbody>{before > 0 && <tr className="connection-spacer" aria-hidden="true"><td colSpan={columns.length} style={{ height: before }} /></tr>}{virtualRows.map(({ index }) => {
      const row = filtered[index];
      if (!row) return null;
      const cells = connectionCells(row, now);
      return <tr key={row.id} data-conn-id={row.id} aria-rowindex={index + 2} aria-selected={selection?.id === row.id}>
        <td><button type="button" title={cells[0]} onClick={() => setSelection(selection?.id === row.id ? undefined : row)}>{cells[0]}</button></td>
        {cells.slice(1).map((value, column) => <td key={columns[column + 1]} title={columns[column + 1] === 'process' ? row.metadata.processPath || value : value}>{value}</td>)}
      </tr>;
    })}{after > 0 && <tr className="connection-spacer" aria-hidden="true"><td colSpan={columns.length} style={{ height: after }} /></tr>}</tbody></table></div></ContextMenu>}
    {selection && <div className="connection-detail"><Button variant="ghost" onClick={() => setSelection(undefined)}>{t('close')}</Button><dl>{Object.entries(selection.metadata).filter(([, value]) => value != null && value !== '').map(([key, value]) => <div key={key}><dt>{t(key)}</dt><dd>{String(value)}</dd></div>)}</dl></div>}
  </div>;
}

import { flexRender, getCoreRowModel, getSortedRowModel, useReactTable, type ColumnDef, type ColumnSizingState, type SortingState } from '@tanstack/react-table';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowDown, ArrowUp, ClipboardPaste, Database, Ellipsis, Plus, Search } from 'lucide-react';
import type { TFunction } from 'i18next';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { bytes, latencyTone } from '../../lib/format';
import { groupId, groupNames, profileLatencyKind, profileLatencyOrder, showProtocol, visibleProfileColumns, visibleProfiles } from '../../lib/profiles';
import { desktop } from '../../lib/tauri';
import { changeStore, changeWorkspace, clipboardImport } from '../../lib/workspaceActions';
import { attempt, useWorkspace, withTestMeasurements, type TestCell } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import type { ServerProfile } from '../../types/models';
import { Button, ContextMenu, Empty, Menu } from '../ui';
import { profileActions } from './profileActions';

function cellMessage(t: TFunction, cell: TestCell | undefined) {
  if (!cell) return undefined;
  if (cell.speedMbps != null) return cell.speedMbps.toFixed(2) + ' MB/s';
  return t(cell.outcome === 'running' ? 'testPending' : cell.outcome === 'skipped' ? 'testSkipped' : 'testFailed');
}

function latencyDisplay(t: TFunction, delay: number | null | undefined, cell?: TestCell) {
  const status = cellMessage(t, cell);
  if (status) return { label: status, tone: 'muted' };
  const label = delay == null ? '—' : delay < 0 ? t(delay === -1 ? 'timedOut' : 'testFailed') : delay + ' ms';
  return { label, tone: latencyTone(delay) };
}

export default function ProfileTable({ data, fitRequest, compact }: { data: Bootstrap; fitRequest: number; compact: boolean }) {
  const { t, i18n } = useTranslation();
  const { store, desktopSettings } = data;
  const group = useWorkspace(state => state.group);
  const search = useWorkspace(state => state.search);
  const sort = useWorkspace(state => state.sort);
  const selection = useWorkspace(state => state.selected);
  const runtime = useWorkspace(state => state.runtime);
  const testCells = useWorkspace(state => state.testCells);
  const testMeasurements = useWorkspace(state => state.testMeasurements);
  const testBusy = useWorkspace(state => state.testBusy);
  const scroll = useRef<HTMLDivElement>(null);
  const [sorting, setSorting] = useState<SortingState>([]);
  const ref = useRef<ColumnSizingState | undefined>(undefined);
  const [pendingSizing, setPendingSizing] = useState<ColumnSizingState>();
  const sortsMeasurements = sort === 'LATENCY' || sort === 'ORIGINAL' && sorting.some(({ id }) => id === 'latency' || id === 'speed' || id === 'exitIp');
  const sortMeasurements = sortsMeasurements ? testMeasurements : undefined;
  const rows = useMemo(() => visibleProfiles(withTestMeasurements(store, sortMeasurements), group, search, sort), [store, group, search, sort, sortMeasurements]);
  const inView = useMemo(() => rows.map(node => node.id), [rows]);
  const names = useMemo(() => groupNames(store), [store]);
  const chosen = useMemo(() => new Set(selection), [selection]);
  const active = runtime?.running ? runtime.activeServerId : undefined;
  const { showNodeLatency } = data.appSettings;
  const readLatency = useCallback((node: ServerProfile) => {
    const result = testMeasurements.get(node.id);
    if (result) node = { ...node, ...result };
    const tests = testCells[node.id];
    const runningKind = tests?.udpLatency?.outcome === 'running' ? 'udp' : tests?.latency?.outcome === 'running' ? 'tcp' : undefined;
    const kind = runningKind ?? profileLatencyKind(node);
    if (kind === 'tcp' && !showNodeLatency) return { protocol: '', label: '—', tone: 'muted' };
    const delay = kind === 'udp' ? node.udpLatencyMs : node.latencyMs;
    const status = kind === 'udp' ? tests?.udpLatency : tests?.latency;
    const protocol = delay != null || status ? kind.toUpperCase() : '';
    return { protocol, ...latencyDisplay(t, delay, status) };
  }, [showNodeLatency, t, testCells, testMeasurements]);
  const readSpeed = useCallback((node: ServerProfile) => {
    const result = testMeasurements.get(node.id);
    return result && 'speedMbps' in result ? result.speedMbps : node.speedMbps;
  }, [testMeasurements]);
  const readExitIp = useCallback((node: ServerProfile) => {
    const result = testMeasurements.get(node.id);
    return result && 'exitIpInfo' in result ? result.exitIpInfo : node.exitIpInfo;
  }, [testMeasurements]);
  const columns = useMemo<ColumnDef<ServerProfile>[]>(() => [
    { id: 'row', header: '#', size: 36, minSize: 30, enableSorting: false, cell: info => info.row.index + 1 },
    { id: 'protocol', header: t('protocol'), size: 84, accessorFn: showProtocol, cell: info => <span className="protocol-chip" data-protocol={info.row.original.protocol}>{String(info.getValue())}</span> },
    { id: 'alias', header: t('alias'), size: 166, minSize: 100, accessorKey: 'name', cell: info => <span className="node-name">{info.row.original.id === active && <i className="status-dot active" />}{String(info.getValue())}{info.row.original.id === active && <span className="active-chip">{t('active')}</span>}</span> },
    { id: 'address', header: t('address'), size: 155, accessorKey: 'address' },
    { id: 'port', header: t('port'), size: 59, minSize: 45, accessorKey: 'port', cell: info => info.getValue() || '—' },
    { id: 'transport', header: t('transport'), size: 74, accessorKey: 'network' },
    { id: 'security', header: t('security'), size: 76, accessorKey: 'tls' },
    { id: 'group', header: t('group'), size: 110, accessorFn: node => names.get(groupId(node)) ?? t('local') },
    { id: 'latency', header: t('latency'), size: 118, minSize: 100, accessorFn: profileLatencyOrder, cell: ({ row }) => {
      const { protocol, label, tone } = readLatency(row.original);
      return <span className={'profile-latency latency ' + tone} title={protocol ? protocol + ' ' + label : undefined}>
        {protocol && <span className="latency-protocol">{protocol}</span>}{protocol ? ' ' : ''}{label}
      </span>;
    } },
    { id: 'speed', header: t('speed'), size: 94, accessorKey: 'speedMbps', cell: ({ row }) => {
      const status = cellMessage(t, testCells[row.id]?.speed);
      if (status) return <span className="muted">{status}</span>;
      const speed = readSpeed(row.original);
      return speed == null ? '—' : speed.toFixed(2) + ' MB/s';
    } },
    { id: 'exitIp', header: t('exitIp'), size: 120, accessorKey: 'exitIpInfo', cell: ({ row }) => cellMessage(t, testCells[row.id]?.exitIp) ?? readExitIp(row.original) ?? '—' },
    { id: 'today', header: t('today'), size: 125, accessorFn: node => (node.todayUploadBytes ?? 0) + (node.todayDownloadBytes ?? 0), cell: ({ row }) => bytes(row.original.todayUploadBytes) + ' / ' + bytes(row.original.todayDownloadBytes) },
    { id: 'total', header: t('total'), size: 125, accessorFn: node => node.uploadBytes + node.downloadBytes, cell: ({ row }) => bytes(row.original.uploadBytes) + ' / ' + bytes(row.original.downloadBytes) },
  ], [active, names, readLatency, readSpeed, readExitIp, testCells, t, i18n.language]);
  const shown = visibleProfileColumns(desktopSettings.visibleColumns);
  const columnVisibility = Object.fromEntries(columns.map(column => [column.id!, shown.includes(column.id!)]));
  const table = useReactTable({ data: rows, columns, getRowId: row => row.id, getCoreRowModel: getCoreRowModel(), getSortedRowModel: getSortedRowModel(),
    state: { sorting: sort === 'ORIGINAL' ? sorting : [], columnVisibility, columnSizing: pendingSizing ?? desktopSettings.columnWidths },
    onSortingChange: value => { useWorkspace.setState({ sort: 'ORIGINAL' }); setSorting(value); },
    onColumnSizingChange: change => { const next = typeof change === 'function' ? change(ref.current ?? desktopSettings.columnWidths) : change; ref.current = next; setPendingSizing(next); },
    columnResizeMode: 'onChange', defaultColumn: { minSize: 46, maxSize: 400 },
  });
  const model = table.getRowModel().rows;
  const fitted = useRef(fitRequest);
  useEffect(() => {
    if (fitRequest === fitted.current || !scroll.current) return;
    fitted.current = fitRequest;
    const context = document.createElement('canvas').getContext('2d');
    if (!context) return;
    const style = getComputedStyle(scroll.current);
    const tableFont = style.fontSize + ' ' + style.fontFamily;
    const latencyFont = (style.getPropertyValue('--ice-small').trim() || style.fontSize) + ' ' + style.getPropertyValue('--ice-mono').trim();
    const widths = { ...desktopSettings.columnWidths };
    for (const column of table.getVisibleLeafColumns()) {
      context.font = tableFont;
      let width = context.measureText(String(column.columnDef.header)).width + 40;
      const isLatency = column.id === 'latency';
      if (isLatency) context.font = latencyFont;
      for (const row of model) {
        const latency = isLatency ? readLatency(row.original) : undefined;
        const value = column.id === 'speed' ? readSpeed(row.original) : column.id === 'exitIp' ? readExitIp(row.original) : row.getValue(column.id);
        const label = latency ? (latency.protocol ? latency.protocol + ' ' : '') + latency.label : String(value ?? '');
        width = Math.max(width, context.measureText(label).width + (column.id === 'alias' && row.id === active ? 90 : 28));
        if (width >= 400) break;
      }
      widths[column.id] = Math.ceil(Math.min(400, Math.max(width, column.columnDef.minSize ?? 46)));
    }
    void attempt(() => changeWorkspace({ columnWidths: widths }), false);
  }, [fitRequest, active, desktopSettings.columnWidths, model, readLatency, readSpeed, readExitIp, table]);
  const rowHeight = compact ? 30 : 38;
  const heights = useVirtualizer({ count: model.length, getScrollElement: () => scroll.current, estimateSize: () => rowHeight, overscan: 8, scrollMargin: rowHeight });
  const width = table.getTotalSize();
  const grid = { gridTemplateColumns: table.getVisibleLeafColumns().map(column => column.getSize() + 'px').join(' '), minWidth: width };
  const saveWidths = () => { if (ref.current) { const widths = ref.current; ref.current = undefined; setPendingSizing(undefined); void attempt(() => changeWorkspace({ columnWidths: widths }), false); } };
  const select = (id: string, control: boolean, shift: boolean) => {
    const anchor = useWorkspace.getState().anchor;
    if (shift && anchor) {
      const from = model.findIndex(row => row.id === anchor);
      const to = model.findIndex(row => row.id === id);
      useWorkspace.setState({ selected: from < 0 ? [id] : model.slice(Math.min(from, to), Math.max(from, to) + 1).map(row => row.id), anchor: from < 0 ? id : anchor });
    } else useWorkspace.setState({ selected: control ? (chosen.has(id) ? selection.filter(item => item !== id) : [...selection, id]) : [id], anchor: id });
  };
  return <div className="profiles-table-area" aria-label={t('nodes')} data-profile-area data-testing={testBusy} tabIndex={0} onKeyDown={event => {
    if (event.target !== event.currentTarget || !model.length || !['ArrowUp', 'ArrowDown', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const index = model.findIndex(row => row.id === selection.at(-1));
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? model.length - 1 : Math.max(0, Math.min(model.length - 1, index + (event.key === 'ArrowUp' ? -1 : 1)));
    const row = model[next];
    if (row) { select(row.id, false, event.shiftKey); heights.scrollToIndex(next); }
  }}>
    <div className="profile-scroll" ref={scroll} onPointerUp={saveWidths}>
      <div role="table" aria-label={t('nodes')} aria-rowcount={model.length + 1}>
        <div className="profile-grid-head" role="rowgroup" style={{ height: rowHeight }}>{table.getHeaderGroups().map(headerGroup => <div role="row" key={headerGroup.id} className="profile-grid" style={grid}>{headerGroup.headers.map(header => <div key={header.id} role="columnheader" className="profile-cell head-cell" aria-sort={header.column.getIsSorted() === 'asc' ? 'ascending' : header.column.getIsSorted() === 'desc' ? 'descending' : 'none'}>
          <button type="button" disabled={!header.column.getCanSort()} onClick={header.column.getToggleSortingHandler()}>{flexRender(header.column.columnDef.header, header.getContext())}{header.column.getIsSorted() === 'asc' ? <ArrowUp size={12} /> : header.column.getIsSorted() === 'desc' ? <ArrowDown size={12} /> : null}</button>
          {header.column.getCanResize() && <div className="resize-column" onMouseDown={event => { header.getResizeHandler()(event); document.addEventListener('mouseup', saveWidths, { once: true }); }} onTouchStart={event => { header.getResizeHandler()(event); document.addEventListener('touchend', saveWidths, { once: true }); }} />}
        </div>)}</div>)}</div>
        {model.length > 0 && <div className="profile-virtual" role="rowgroup" style={{ height: heights.getTotalSize(), minWidth: width }}>{heights.getVirtualItems().map(item => {
          const row = model[item.index];
          if (!row) return null;
          const id = row.id;
          const selected = chosen.has(id);
          return <ContextMenu key={id} actions={profileActions(t, selected ? selection : [id], inView)} onOpen={() => { if (!selected) select(id, false, false); }}>
            <div className={'profile-grid profile-data-row' + (selected ? ' selected' : '') + (id === active ? ' active-row' : '')} role="row" aria-selected={selected} aria-rowindex={item.index + 2} style={{ ...grid, height: item.size, transform: 'translateY(' + (item.start - rowHeight) + 'px)' }}
              onClick={event => { scroll.current?.closest<HTMLElement>('[data-profile-area]')?.focus({ preventScroll: true }); select(id, event.ctrlKey || event.metaKey, event.shiftKey); }}
              onDoubleClick={() => { if (desktopSettings.doubleClickToActivate && runtime?.coreReady) void changeStore(() => desktop.activate(id)); }}>
              {row.getVisibleCells().map(cell => {
                const value = cell.column.id === 'exitIp' ? readExitIp(row.original) : cell.getValue();
                return <div role="cell" key={cell.id} className={'profile-cell col-' + cell.column.id} title={typeof value === 'string' ? value : undefined}>{flexRender(cell.column.columnDef.cell, cell.getContext()) ?? '—'}</div>;
              })}
            </div>
          </ContextMenu>;
        })}</div>}
      </div>
    </div>
    {model.length === 0 && <div className="profile-empty"><Empty icon={search ? <Search size={27} /> : <Database size={28} />} title={t(search ? 'noResults' : group ? 'emptyGroup' : 'emptyNodes')} hint={!search ? t('emptyNodeHint') : undefined}>
      {search ? <Button onClick={() => useWorkspace.setState({ search: '' })}>{t('clearSearch')}</Button> : <><Button onClick={() => void attempt(clipboardImport)}><ClipboardPaste size={15} />{t('pasteShort')}</Button><Button variant="primary" onClick={() => useWorkspace.getState().open({ name: 'node' })}><Plus size={15} />{t('addNode')}</Button></>}
    </Empty></div>}
    <div className="table-footer"><span>{t('serverCount', { count: model.length })}{selection.length > 0 && <> · {t('selected', { count: selection.length })}</>}</span><Menu className="compact-menu" label={t('more')} icon={<Ellipsis size={17} />} align="end" arrow={false} actions={profileActions(t, selection, inView)} /></div>
  </div>;
}

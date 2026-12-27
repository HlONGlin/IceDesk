import { flexRender, getCoreRowModel, getSortedRowModel, useReactTable, type ColumnDef, type ColumnSizingState, type Row, type SortingState } from '@tanstack/react-table';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowDown, ArrowUp, ClipboardPaste, Database, Ellipsis, Gauge, LoaderCircle, Play, Plus, Search } from 'lucide-react';
import type { TFunction } from 'i18next';
import React, { useCallback, useDeferredValue, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useShallow } from 'zustand/react/shallow';
import { bytes, latencyTone } from '../../lib/format';
import { columnIds, groupId, groupNames, profileLatencyKind, profileLatencyOrder, showProtocol, visibleProfileColumns, visibleProfiles } from '../../lib/profiles';
import { changeWorkspace, clipboardImport } from '../../lib/workspaceActions';
import { attempt, useWorkspace, withTestMeasurements, type TestCell, type TestRow } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import type { ServerProfile } from '../../types/models';
import { Button, ContextMenu, Empty, Menu } from '../ui';
import { activateProfile, profileActions, runTest } from './profileActions';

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

function nodeLatency(t: TFunction, node: ServerProfile, tests: TestRow | undefined, showNodeLatency: boolean) {
  const runningKind = tests?.udpLatency?.outcome === 'running' ? 'udp' : tests?.latency?.outcome === 'running' ? 'tcp' : undefined;
  const kind = runningKind ?? profileLatencyKind(node);
  if (kind === 'tcp' && !showNodeLatency) return { protocol: '', label: '—', tone: 'muted' };
  const delay = kind === 'udp' ? node.udpLatencyMs : node.latencyMs;
  const status = kind === 'udp' ? tests?.udpLatency : tests?.latency;
  const protocol = delay != null || status ? kind.toUpperCase() : '';
  return { protocol, ...latencyDisplay(t, delay, status) };
}

interface ProfileRowProps {
  row: Row<ServerProfile>;
  virtualIndex: number;
  size: number;
  translateY: number;
  gridTemplateColumns: string;
  minWidth: number;
  selected: boolean;
  isActive: boolean;
  isActivating: boolean;
  showNodeLatency: boolean;
  tracksTraffic: boolean;
  activeLabel: string;
  canActivate: boolean;
  testBusy: boolean;
  t: TFunction;
  onSelect: (id: string, control: boolean, shift: boolean) => void;
  onEdit: (id: string) => void;
  onActivate: (id: string) => void;
  onTestDelay: (id: string) => void;
}

const ProfileRow = React.memo(function ProfileRow({
  row,
  virtualIndex,
  size,
  translateY,
  gridTemplateColumns,
  minWidth,
  selected,
  isActive,
  isActivating,
  showNodeLatency,
  tracksTraffic,
  activeLabel,
  canActivate,
  testBusy,
  t,
  onSelect,
  onEdit,
  onActivate,
  onTestDelay,
}: ProfileRowProps) {
  const id = row.id;
  const node = row.original;
  const [tests, measurement, liveTraffic] = useWorkspace(useShallow(state => [
    state.testCells[id],
    state.testMeasurements.get(id),
    tracksTraffic ? state.trafficTotals?.[id] : undefined,
  ] as const));
  const mergedNode = measurement ? { ...node, ...measurement } : node;
  const usage = liveTraffic ?? node;

  return (
    <div
      data-row-id={id}
      className={'profile-grid profile-data-row' + (selected ? ' selected' : '') + (isActive ? ' active-row' : '') + (!isActive && isActivating ? ' activating-row' : '')}
      role="row"
      aria-selected={selected}
      aria-rowindex={virtualIndex + 2}
      style={{ gridTemplateColumns, minWidth, height: size, transform: 'translateY(' + translateY + 'px)' }}
      onClick={event => onSelect(id, event.ctrlKey || event.metaKey, event.shiftKey)}
      onDoubleClick={() => onEdit(id)}
    >
      {row.getVisibleCells().map(cell => {
        const colId = cell.column.id;
        if (colId === 'alias') {
          return (
            <div role="cell" key={cell.id} className="profile-cell col-alias" title={node.name}>
              <span className="node-name">
                {isActive && <i className="status-dot active" />}
                <span className="node-name-text">{node.name}</span>
                {isActive && <span className="active-chip">{activeLabel}</span>}
              </span>
              <span className="row-quick-actions" onClick={event => event.stopPropagation()} onDoubleClick={event => event.stopPropagation()}>
                {!isActive && (
                  <button
                    type="button"
                    className="row-action-btn"
                    title={t('activate')}
                    aria-label={t('activate')}
                    disabled={!canActivate || isActivating}
                    onClick={() => onActivate(id)}
                  >
                    {isActivating ? <LoaderCircle size={13} className="spinning" /> : <Play size={12} />}
                  </button>
                )}
                <button
                  type="button"
                  className="row-action-btn"
                  title={t('realDelay')}
                  aria-label={t('realDelay')}
                  disabled={!canActivate || tests?.latency?.outcome === 'running'}
                  onClick={() => onTestDelay(id)}
                >
                  <Gauge size={13} />
                </button>
              </span>
            </div>
          );
        }
        if (colId === 'latency') {
          const { protocol, label, tone } = nodeLatency(t, mergedNode, tests, showNodeLatency);
          const isTesting = tests?.latency?.outcome === 'running' || tests?.udpLatency?.outcome === 'running';
          const full = protocol ? protocol + ' ' + label : undefined;
          return (
            <div role="cell" key={cell.id} className="profile-cell col-latency">
              <span className={'profile-latency latency ' + tone + (isTesting ? ' is-testing' : '')} title={full}>
                {isTesting && <span className="testing-dot" aria-hidden="true" />}
                {protocol && <span className="latency-protocol">{protocol}</span>}{protocol ? ' ' : ''}<span className="latency-value">{label}</span>
              </span>
            </div>
          );
        }
        if (colId === 'speed') {
          const status = cellMessage(t, tests?.speed);
          const speed = mergedNode.speedMbps;
          const text = status ? <span className="muted">{status}</span> : (speed == null ? '—' : speed.toFixed(2) + ' MB/s');
          return <div role="cell" key={cell.id} className="profile-cell col-speed">{text}</div>;
        }
        if (colId === 'exitIp') {
          const ip = mergedNode.exitIpInfo;
          return (
            <div role="cell" key={cell.id} className="profile-cell col-exitIp">
              <span title={ip ?? undefined}>{cellMessage(t, tests?.exitIp) ?? ip ?? '—'}</span>
            </div>
          );
        }
        if (colId === 'today') {
          return (
            <div role="cell" key={cell.id} className="profile-cell col-today">
              {bytes(usage.todayUploadBytes) + ' / ' + bytes(usage.todayDownloadBytes)}
            </div>
          );
        }
        if (colId === 'total') {
          return (
            <div role="cell" key={cell.id} className="profile-cell col-total">
              {bytes(usage.uploadBytes) + ' / ' + bytes(usage.downloadBytes)}
            </div>
          );
        }
        const value = cell.getValue();
        return (
          <div role="cell" key={cell.id} className={'profile-cell col-' + colId} title={typeof value === 'string' ? value : undefined}>
            {flexRender(cell.column.columnDef.cell, cell.getContext()) ?? '—'}
          </div>
        );
      })}
    </div>
  );
});

const EMPTY_SORTING: SortingState = [];

function ProfileTableInner({ data, fitRequest, compact }: { data: Bootstrap; fitRequest: number; compact: boolean }) {
  const { t, i18n } = useTranslation();
  const { store, desktopSettings } = data;
  const group = useWorkspace(state => state.group);
  const rawSearch = useWorkspace(state => state.search);
  const deferredSearch = useDeferredValue(rawSearch);
  const search = rawSearch ? deferredSearch : '';
  const sort = useWorkspace(state => state.sort);
  const selection = useWorkspace(state => state.selected);
  const startupNode = useWorkspace(state => state.startupNode);
  const active = useWorkspace(state => state.runtime?.running ? state.runtime.activeServerId : undefined);
  const coreReady = useWorkspace(state => Boolean(state.runtime?.coreReady ?? data.runtimeStatus?.coreReady));
  const activatingId = useWorkspace(state => state.activatingId);
  const testBusy = useWorkspace(state => state.testBusy);
  const scroll = useRef<HTMLDivElement>(null);
  const contextRowRef = useRef<string | undefined>(undefined);
  const [sorting, setSorting] = useState<SortingState>([]);
  const ref = useRef<ColumnSizingState | undefined>(undefined);
  const [pendingSizing, setPendingSizing] = useState<ColumnSizingState>();
  const resizeRafRef = useRef<number | undefined>(undefined);
  const resizeTimeoutRef = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => { if (resizeRafRef.current != null) cancelAnimationFrame(resizeRafRef.current); }, []);

  const { servers, localGroups, subscriptions } = store;
  const profiles = useMemo(() => ({ servers, localGroups, subscriptions }), [servers, localGroups, subscriptions]);
  const sortsMeasurements = sort === 'LATENCY' || (sort === 'ORIGINAL' && sorting.some(({ id }) => id === 'latency' || id === 'speed' || id === 'exitIp'));
  const sortsTraffic = sort === 'ORIGINAL' && sorting.some(({ id }) => id === 'today' || id === 'total');
  const sortMeasurements = useWorkspace(state => sortsMeasurements ? state.testMeasurements : undefined);
  const sortTraffic = useWorkspace(state => sortsTraffic ? state.trafficTotals : undefined);
  const visible = useMemo(() => visibleProfiles(withTestMeasurements(profiles, sortMeasurements), group, search, sort), [profiles, group, search, sort, sortMeasurements]);
  const rows = useMemo(() => sortTraffic ? visible.map(node => sortTraffic[node.id] ? { ...node, ...sortTraffic[node.id] } : node) : visible, [visible, sortTraffic]);
  const inView = useMemo(() => visible.map(node => node.id), [visible]);
  const inViewRef = useRef(inView);
  inViewRef.current = inView;
  const names = useMemo(() => groupNames({ localGroups, subscriptions }), [localGroups, subscriptions]);
  const chosen = useMemo(() => new Set(selection), [selection]);
  const chosenRef = useRef(chosen);
  chosenRef.current = chosen;
  const showNodeLatency = data.appSettings.showNodeLatency;

  const columns = useMemo<ColumnDef<ServerProfile>[]>(() => [
    { id: 'row', header: '#', size: 36, minSize: 30, enableSorting: false, cell: info => info.row.index + 1 },
    { id: 'protocol', header: t('protocol'), size: 84, accessorFn: showProtocol, cell: info => <span className="protocol-chip" data-protocol={info.row.original.protocol}>{String(info.getValue())}</span> },
    { id: 'alias', header: t('alias'), size: 166, minSize: 100, accessorKey: 'name' },
    { id: 'address', header: t('address'), size: 155, accessorKey: 'address' },
    { id: 'port', header: t('port'), size: 59, minSize: 45, accessorKey: 'port', cell: info => info.getValue() || '—' },
    { id: 'transport', header: t('transport'), size: 74, accessorKey: 'network' },
    { id: 'security', header: t('security'), size: 76, accessorKey: 'tls' },
    { id: 'group', header: t('group'), size: 110, accessorFn: node => names.get(groupId(node)) ?? t('local') },
    { id: 'latency', header: t('latency'), size: 118, minSize: 100, accessorFn: profileLatencyOrder, sortDescFirst: false },
    { id: 'speed', header: t('speed'), size: 94, accessorKey: 'speedMbps' },
    { id: 'exitIp', header: t('exitIp'), size: 120, accessorKey: 'exitIpInfo' },
    { id: 'today', header: t('today'), size: 125, accessorFn: node => (node.todayUploadBytes ?? 0) + (node.todayDownloadBytes ?? 0) },
    { id: 'total', header: t('total'), size: 125, accessorFn: node => node.uploadBytes + node.downloadBytes },
  ], [names, t, i18n.language]);

  const shownColumns = useMemo(() => visibleProfileColumns(desktopSettings.visibleColumns), [desktopSettings.visibleColumns]);
  const tracksTraffic = shownColumns.includes('today') || shownColumns.includes('total');
  const columnVisibility = useMemo(() => Object.fromEntries(columnIds.map(id => [id, shownColumns.includes(id)])), [shownColumns]);

  const tableSorting = sort === 'ORIGINAL' ? sorting : EMPTY_SORTING;

  const table = useReactTable({
    data: rows,
    columns,
    getRowId: row => row.id,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    autoResetPageIndex: false,
    state: {
      sorting: tableSorting,
      columnVisibility,
      columnSizing: pendingSizing ?? desktopSettings.columnWidths,
    },
    onSortingChange: value => {
      if (useWorkspace.getState().sort !== 'ORIGINAL') {
        useWorkspace.setState({ sort: 'ORIGINAL' });
      }
      setSorting(prev => {
        const base = sort === 'ORIGINAL' ? prev : EMPTY_SORTING;
        return typeof value === 'function' ? value(base) : value;
      });
    },
    onColumnSizingChange: change => {
      const next = typeof change === 'function' ? change(ref.current ?? desktopSettings.columnWidths) : change;
      ref.current = next;
      if (resizeRafRef.current == null) {
        resizeRafRef.current = requestAnimationFrame(() => {
          resizeRafRef.current = undefined;
          if (ref.current) setPendingSizing(ref.current);
        });
      }
    },
    columnResizeMode: 'onChange',
    defaultColumn: { minSize: 46, maxSize: 400 },
  });

  const model = table.getRowModel().rows;
  const modelRef = useRef(model);
  modelRef.current = model;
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
    const { testCells, testMeasurements } = useWorkspace.getState();
    for (const column of table.getVisibleLeafColumns()) {
      context.font = tableFont;
      let width = context.measureText(String(column.columnDef.header)).width + 40;
      const isLatency = column.id === 'latency';
      const isMeasured = isLatency || column.id === 'speed' || column.id === 'exitIp';
      if (isLatency) context.font = latencyFont;
      for (const row of model) {
        const result = isMeasured ? testMeasurements.get(row.id) : undefined;
        const node = result ? { ...row.original, ...result } : row.original;
        const latency = isLatency ? nodeLatency(t, node, testCells[row.id], showNodeLatency) : undefined;
        const value = column.id === 'speed' ? node.speedMbps : column.id === 'exitIp' ? node.exitIpInfo : row.getValue(column.id);
        const label = latency ? (latency.protocol ? latency.protocol + ' ' : '') + latency.label : String(value ?? '');
        width = Math.max(width, context.measureText(label).width + (column.id === 'alias' && row.id === active ? 90 : 28));
        if (width >= 400) break;
      }
      widths[column.id] = Math.ceil(Math.min(400, Math.max(width, column.columnDef.minSize ?? 46)));
    }
    void attempt(() => changeWorkspace({ columnWidths: widths }), false);
  }, [fitRequest, active, desktopSettings.columnWidths, model, showNodeLatency, t, table]);

  const rowHeight = compact ? 30 : 38;
  const heights = useVirtualizer({
    count: model.length,
    getScrollElement: () => scroll.current,
    estimateSize: () => rowHeight,
    overscan: 8,
    scrollMargin: rowHeight,
  });

  useLayoutEffect(() => {
    if (!startupNode) return;
    const index = model.findIndex(row => row.id === startupNode);
    if (index < 0 || rawSearch || selection.length) {
      useWorkspace.setState({ startupNode: undefined });
      return;
    }
    const viewport = scroll.current;
    if (!viewport) return;
    const reveal = () => {
      if (!viewport.clientHeight || useWorkspace.getState().startupNode !== startupNode) return;
      heights.scrollToIndex(index, { align: 'center' });
      useWorkspace.setState({ startupNode: undefined, selected: [startupNode], anchor: startupNode });
    };
    reveal();
    if (!viewport.clientHeight && typeof ResizeObserver !== 'undefined') {
      const observer = new ResizeObserver(reveal);
      observer.observe(viewport);
      return () => observer.disconnect();
    }
  }, [startupNode, model, rawSearch, selection.length, heights]);

  const width = table.getTotalSize();
  const gridTemplateColumns = table.getVisibleLeafColumns().map(column => column.getSize() + 'px').join(' ');
  const headGridStyle = useMemo(() => ({ gridTemplateColumns, minWidth: width }), [gridTemplateColumns, width]);

  const saveWidths = () => {
    if (ref.current) {
      const widths = ref.current;
      ref.current = undefined;
      setPendingSizing(undefined);
      void attempt(() => changeWorkspace({ columnWidths: widths }), false);
    }
  };

  const handleColumnResizeEnd = () => {
    if (resizeTimeoutRef.current) clearTimeout(resizeTimeoutRef.current);
    resizeTimeoutRef.current = setTimeout(saveWidths, 300);
  };

  const select = useCallback((id: string, control: boolean, shift: boolean) => {
    const state = useWorkspace.getState();
    const currentRows = modelRef.current;
    const currentChosen = chosenRef.current;
    if (shift && state.anchor) {
      const from = currentRows.findIndex(row => row.id === state.anchor);
      const to = currentRows.findIndex(row => row.id === id);
      useWorkspace.setState({
        selected: from < 0 ? [id] : currentRows.slice(Math.min(from, to), Math.max(from, to) + 1).map(row => row.id),
        anchor: from < 0 ? id : state.anchor,
      });
    } else {
      useWorkspace.setState({
        selected: control ? (currentChosen.has(id) ? state.selected.filter(item => item !== id) : [...state.selected, id]) : [id],
        anchor: id,
      });
    }
  }, []);

  const handleRowSelect = useCallback((id: string, control: boolean, shift: boolean) => {
    scroll.current?.closest<HTMLElement>('[data-profile-area]')?.focus({ preventScroll: true });
    select(id, control, shift);
  }, [select]);

  const handleRowEdit = useCallback((id: string) => {
    useWorkspace.getState().open({ name: 'node', id });
  }, []);

  const handleRowActivate = useCallback((id: string) => {
    void activateProfile(id);
  }, []);

  const handleRowTestDelay = useCallback((id: string) => {
    void runTest('delay', [id]);
  }, []);

  useEffect(() => {
    return () => {
      if (resizeTimeoutRef.current) clearTimeout(resizeTimeoutRef.current);
    };
  }, []);

  const activeLabel = t('active');

  return <div className="profiles-table-area" aria-label={t('nodes')} data-profile-area data-testing={testBusy} tabIndex={0} onKeyDown={event => {
    if (event.target !== event.currentTarget || !model.length) return;
    if (event.key === 'Enter') {
      const targetId = selection.at(-1);
      if (targetId && coreReady) { event.preventDefault(); void activateProfile(targetId); }
      return;
    }
    if (!['ArrowUp', 'ArrowDown', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const index = model.findIndex(row => row.id === selection.at(-1));
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? model.length - 1 : Math.max(0, Math.min(model.length - 1, index + (event.key === 'ArrowUp' ? -1 : 1)));
    const row = model[next];
    if (row) { select(row.id, false, event.shiftKey); heights.scrollToIndex(next); }
  }}>
    <div className="profile-scroll" ref={scroll} onPointerUp={handleColumnResizeEnd}>
      <div role="table" aria-label={t('nodes')} aria-rowcount={model.length + 1}>
        <div className="profile-grid-head" role="rowgroup" style={{ height: rowHeight }}>{table.getHeaderGroups().map(headerGroup => <div role="row" key={headerGroup.id} className="profile-grid" style={headGridStyle}>{headerGroup.headers.map(header => <div key={header.id} role="columnheader" className="profile-cell head-cell" aria-sort={header.column.getIsSorted() === 'asc' ? 'ascending' : header.column.getIsSorted() === 'desc' ? 'descending' : 'none'}>
          <button type="button" disabled={!header.column.getCanSort()} onClick={header.column.getToggleSortingHandler()}>{flexRender(header.column.columnDef.header, header.getContext())}{header.column.getIsSorted() === 'asc' ? <ArrowUp size={12} /> : header.column.getIsSorted() === 'desc' ? <ArrowDown size={12} /> : null}</button>
          {header.column.getCanResize() && <div className="resize-column" onMouseDown={event => { header.getResizeHandler()(event); document.addEventListener('mouseup', handleColumnResizeEnd, { once: true }); }} onTouchStart={event => { header.getResizeHandler()(event); document.addEventListener('touchend', handleColumnResizeEnd, { once: true }); }} />}
        </div>)}</div>)}</div>
        {model.length > 0 && <ContextMenu actions={() => {
          const rowId = contextRowRef.current;
          const currentSelected = useWorkspace.getState().selected;
          const ids = rowId
            ? (currentSelected.includes(rowId) ? [rowId, ...currentSelected.filter(id => id !== rowId)] : [rowId])
            : currentSelected;
          return profileActions(t, ids, inViewRef.current);
        }}>
          <div className="profile-virtual" role="rowgroup" style={{ height: heights.getTotalSize(), minWidth: width }} onContextMenuCapture={event => {
            const rowEl = (event.target as HTMLElement | null)?.closest<HTMLElement>('[data-row-id]');
            const rowId = rowEl?.dataset.rowId;
            contextRowRef.current = rowId;
            if (rowId && !chosenRef.current.has(rowId)) select(rowId, false, false);
          }}>
            {heights.getVirtualItems().map(item => {
              const row = model[item.index];
              if (!row) return null;
              const id = row.id;
              return (
                <ProfileRow
                  key={id}
                  row={row}
                  virtualIndex={item.index}
                  size={item.size}
                  translateY={item.start - rowHeight}
                  gridTemplateColumns={gridTemplateColumns}
                  minWidth={width}
                  selected={chosen.has(id)}
                  isActive={id === active}
                  isActivating={id === activatingId}
                  showNodeLatency={showNodeLatency}
                  tracksTraffic={tracksTraffic}
                  activeLabel={activeLabel}
                  canActivate={coreReady}
                  testBusy={testBusy}
                  t={t}
                  onSelect={handleRowSelect}
                  onEdit={handleRowEdit}
                  onActivate={handleRowActivate}
                  onTestDelay={handleRowTestDelay}
                />
              );
            })}
          </div>
        </ContextMenu>}
      </div>
    </div>
    {model.length === 0 && <div className="profile-empty"><Empty icon={rawSearch ? <Search size={27} /> : <Database size={28} />} title={t(rawSearch ? 'noResults' : group ? 'emptyGroup' : 'emptyNodes')} hint={!rawSearch ? t('emptyNodeHint') : undefined}>
      {rawSearch ? <Button onClick={() => useWorkspace.setState({ search: '' })}>{t('clearSearch')}</Button> : <><Button onClick={() => void attempt(clipboardImport)}><ClipboardPaste size={15} />{t('pasteShort')}</Button><Button variant="primary" onClick={() => useWorkspace.getState().open({ name: 'node' })}><Plus size={15} />{t('addNode')}</Button></>}
    </Empty></div>}
    <div className="table-footer"><span>{t('serverCount', { count: model.length })}{selection.length > 0 && <> · {t('selected', { count: selection.length })}</>}</span><Menu className="compact-menu" label={t('more')} icon={<Ellipsis size={17} />} align="end" arrow={false} actions={() => profileActions(t, selection, inView)} /></div>
  </div>;
}

const ProfileTable = React.memo(ProfileTableInner, (prev, next) =>
  prev.fitRequest === next.fitRequest
  && prev.compact === next.compact
  && prev.data.store === next.data.store
  && prev.data.desktopSettings.visibleColumns === next.data.desktopSettings.visibleColumns
  && prev.data.desktopSettings.columnWidths === next.data.desktopSettings.columnWidths
  && prev.data.appSettings.showNodeLatency === next.data.appSettings.showNodeLatency,
);

export default ProfileTable;

import { useVirtualizer } from '@tanstack/react-virtual';
import { Check, FolderOpen, Search, SquareTerminal } from 'lucide-react';
import { memo, useCallback, useDeferredValue, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { copy } from '../../lib/workspaceActions';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { LogEntry } from '../../types/ipc';
import { Button, Empty, IconButton, Menu } from '../ui';

const levels = ['debug', 'info', 'warning', 'error'];
const logKeys = new WeakMap<LogEntry, number>();
let nextLogKey = 0;

function logKey(log: LogEntry) {
  const key = logKeys.get(log);
  if (key !== undefined) return key;
  logKeys.set(log, nextLogKey);
  return nextLogKey++;
}

const LogLine = memo(function LogLine({ log }: { log: LogEntry }) {
  return <div className="log-line" data-level={log.level}><span className="log-time">{log.timestamp}</span>{' '}<span className="log-badge">{log.level}</span>{' '}<span className="log-source">{log.source}</span>{' '}<span className="log-msg">{log.message}</span></div>;
});

export default function LogsView() {
  const { t } = useTranslation();
  const logs = useWorkspace(state => state.logs);
  const [level, setLevel] = useState('');
  const [term, setTerm] = useState('');
  const [frozen, setFrozen] = useState<typeof logs>();
  const [scrolling, setScrolling] = useState(true);
  const ref = useRef<HTMLDivElement>(null);
  const selected = useRef('');
  const live = useDeferredValue(logs);
  const source = frozen ?? live;
  const query = term.trim().toLowerCase();
  const visible = useMemo(() => level || query ? source.filter(log =>
    (!level || level === log.level) && (!query || log.source.toLowerCase().includes(query) || log.message.toLowerCase().includes(query))
  ) : source, [source, level, query]);
  const getItemKey = useCallback((index: number) => {
    const entry = visible[index];
    return entry ? logKey(entry) : index;
  }, [visible]);
  const virtualizer = useVirtualizer({
    count: visible.length,
    getScrollElement: () => ref.current,
    estimateSize: () => 24,
    getItemKey,
    overscan: 12,
  });
  const format = (log: (typeof logs)[number]) => log.timestamp + ' [' + log.level + '] [' + log.source + '] ' + log.message;
  useLayoutEffect(() => {
    if (!scrolling || !visible.length || !ref.current) return;
    virtualizer.scrollToIndex(visible.length - 1, { align: 'end' });
  }, [visible, scrolling, virtualizer]);
  return <div className="inspector-body">
    <div className="inspector-toolbar">
      <label className="searchbox"><Search size={14} /><input type="search" aria-label={t('searchLogs')} placeholder={t('searchLogs')} value={term} onChange={event => setTerm(event.target.value)} /></label>
      <select className="field-control" aria-label={t('level')} value={level} onChange={event => setLevel(event.target.value)}><option value="">{t('level')}</option>{levels.map(item => <option key={item} value={item}>{t(item)}</option>)}</select>
      <IconButton label={t('openLogs')} onClick={() => void attempt(desktop.openLogs)}><FolderOpen size={15} /></IconButton>
      <Menu label={t('more')} actions={() => [
        { label: t('copySelection'), run: () => { if (selected.current) void attempt(() => copy(selected.current)); } },
        { label: t('copyAll'), disabled: !logs.length, run: () => void attempt(() => copy(logs.map(format).join('\n'))) },
        { label: t('clear'), run: () => { useWorkspace.setState({ logs: [] }); if (frozen) setFrozen([]); } },
        { label: t('autoRefresh'), icon: !frozen ? <Check size={14} /> : <span className="menu-check-spacer" aria-hidden="true" />, run: () => setFrozen(frozen ? undefined : logs) },
        { label: t('autoScroll'), icon: scrolling ? <Check size={14} /> : <span className="menu-check-spacer" aria-hidden="true" />, run: () => setScrolling(!scrolling) },
      ]} />
    </div>
    {!visible.length ? <Empty icon={<SquareTerminal size={25} />} title={t(term || level ? 'noResults' : 'noLogs')} hint={t('noLogsHint')} /> : <div ref={ref} className="log-output" aria-label={t('logs')} tabIndex={0} onMouseUp={() => { selected.current = window.getSelection()?.toString() ?? ''; }} onKeyUp={() => { selected.current = window.getSelection()?.toString() ?? ''; }}>
      <div className="log-virtual" style={{ height: virtualizer.getTotalSize() }}>
        {virtualizer.getVirtualItems().map(item => {
          const log = visible[item.index];
          if (!log) return null;
          return <div key={item.key} data-index={item.index} ref={virtualizer.measureElement} className="log-virtual-row" style={{ transform: 'translateY(' + item.start + 'px)' }}>
            <LogLine log={log} />
          </div>;
        })}
      </div>
    </div>}
    {!scrolling && visible.length > 0 && <div className="inspector-toolbar"><Button onClick={() => { if (visible.length) virtualizer.scrollToIndex(visible.length - 1, { align: 'end' }); }}>{t('scrollBottom')}</Button></div>}
  </div>;
}

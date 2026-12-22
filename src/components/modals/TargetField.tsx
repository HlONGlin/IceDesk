import { useVirtualizer } from '@tanstack/react-virtual';
import { Check, ChevronDown, Search } from 'lucide-react';
import { useId, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { groupId, groupsInOrder, showProtocol } from '../../lib/profiles';
import type { ServerStore } from '../../types/models';
import { Button, Modal } from '../ui';
import type { Choice } from './fields';

const groupTargets = 'group-targets';
const ungrouped = 'group:';
const normalize = (value: string) => value.normalize('NFKC').toLocaleLowerCase();

interface TargetOption {
  id: string;
  name: string;
  details: string;
  scope: string;
  search: string;
}

export function useTargetCatalog(store: ServerStore, kind: 'routing' | 'chain', excludedGroup?: string) {
  const { t } = useTranslation();
  return useMemo(() => {
    const routing = kind === 'routing';
    const groups = groupsInOrder(store);
    const names = new Map(groups.map(group => [group.id, group.name]));
    const entries = new Map<string, TargetOption>();
    const scopes: Choice[] = [];
    const add = (id: string, name: string, details: string, scope: string, keyword = '') => {
      entries.set(id, { id, name, details, scope, search: normalize([name, details, keyword].join(' ')) });
    };

    if (routing && groups.length) {
      scopes.push([groupTargets, t('outboundGroups')]);
      for (const group of groups) add('group:' + group.id, group.name, t('outboundGroup'), groupTargets);
    }

    const nodeScopes = new Set<string>();
    for (const node of store.servers) {
      if (routing ? node.customRawYaml != null : Boolean(node.customRawYaml)) continue;
      if (excludedGroup && (node.groupId === excludedGroup || node.subscriptionId === excludedGroup)) continue;
      const group = groupId(node);
      const name = names.get(group);
      const scope = names.has(group) ? 'group:' + group : ungrouped;
      const host = node.address.includes(':') ? '[' + node.address + ']' : node.address;
      const details = [showProtocol(node), host && host + ':' + node.port, name ?? t('local')].filter(Boolean).join(' · ');
      add(routing ? 'node:' + node.id : node.id, node.name, details, scope, node.protocol);
      nodeScopes.add(scope);
    }

    if (nodeScopes.has(ungrouped)) scopes.push([ungrouped, t('local')]);
    for (const group of groups) {
      const scope = 'group:' + group.id;
      if (nodeScopes.has(scope)) scopes.push([scope, group.name]);
    }
    return { entries, scopes };
  }, [store, kind, excludedGroup, t]);
}

interface TargetFieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  catalog: ReturnType<typeof useTargetCatalog>;
  emptyLabel: string;
  missingLabel: string;
  compact?: boolean;
}

export function TargetField(props: TargetFieldProps) {
  const { label, value, catalog, emptyLabel, missingLabel, compact } = props;
  const id = useId();
  const trigger = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  const selected = catalog.entries.get(value);
  const text = selected?.name ?? (value ? missingLabel : emptyLabel);
  const display = selected?.scope === groupTargets ? selected.details + ' · ' + text : text;

  if (compact) {
    return <>
      <button
        ref={trigger}
        type="button"
        id={id}
        className={'field-control target-field-button is-compact' + (value ? ' has-target' : '')}
        aria-label={label + ': ' + display}
        aria-haspopup="dialog"
        aria-expanded={open}
        title={selected ? text + ' · ' + selected.details : text}
        onClick={() => setOpen(true)}
      >
        <span>{display}</span><ChevronDown size={13} aria-hidden="true" />
      </button>
      {open && <TargetPicker {...props} onClose={() => setOpen(false)} restoreFocus={() => trigger.current?.focus({ preventScroll: true })} />}
    </>;
  }

  return <div className="field">
    <label id={id + '-label'} htmlFor={id}>{label}</label>
    <button ref={trigger} type="button" id={id} className="field-control target-field-button" aria-haspopup="dialog" aria-expanded={open} aria-labelledby={id + '-label ' + id + '-value'} title={selected ? text + ' · ' + selected.details : text} onClick={() => setOpen(true)}>
      <span id={id + '-value'}>{display}</span><ChevronDown size={14} aria-hidden="true" />
    </button>
    {open && <TargetPicker {...props} onClose={() => setOpen(false)} restoreFocus={() => trigger.current?.focus({ preventScroll: true })} />}
  </div>;
}

function TargetPicker({ label, value, catalog, emptyLabel, onChange, onClose, restoreFocus }: TargetFieldProps & { onClose: () => void; restoreFocus: () => void }) {
  const { t } = useTranslation();
  const listId = useId();
  const search = useRef<HTMLInputElement>(null);
  const [scroll, setScroll] = useState<HTMLDivElement | null>(null);
  const [query, setQuery] = useState('');
  const [scope, setScope] = useState('');
  const [activeIndex, setActiveIndex] = useState(-1);
  const term = normalize(query).trim();
  const matches = useMemo(() => {
    const words = term ? term.split(/\s+/) : [];
    const result: TargetOption[] = [];
    for (const option of catalog.entries.values()) {
      if (scope && option.scope !== scope) continue;
      if (!words.every(word => option.search.includes(word))) continue;
      if (option.id === value) result.unshift(option);
      else result.push(option);
    }
    return result;
  }, [catalog, scope, term, value]);
  const rows = useVirtualizer({ count: matches.length, getScrollElement: () => scroll, estimateSize: () => 48, overscan: 5 });
  const visibleRows = rows.getVirtualItems();
  const activeId = visibleRows.some(row => row.index === activeIndex) ? listId + '-' + activeIndex : undefined;
  const resetResults = () => {
    setActiveIndex(-1);
    if (scroll) scroll.scrollTop = 0;
  };
  const choose = (id: string) => {
    onChange(id);
    onClose();
  };
  const navigate = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.nativeEvent.isComposing || event.keyCode === 229 || !matches.length) return;
    if (event.key === 'Enter') {
      const option = matches[activeIndex] ?? (term ? matches[0] : undefined);
      if (option) {
        event.preventDefault();
        choose(option.id);
      }
    } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      const step = event.key === 'ArrowDown' ? 1 : -1;
      const next = activeIndex === -1 && step < 0 ? matches.length - 1 : Math.max(0, Math.min(activeIndex + step, matches.length - 1));
      setActiveIndex(next);
      rows.scrollToIndex(next, { align: 'auto' });
    }
  };

  return <Modal title={label} className="target-picker" onClose={onClose} onOpenAutoFocus={event => {
    event.preventDefault();
    search.current?.focus();
  }} onCloseAutoFocus={event => {
    event.preventDefault();
    restoreFocus();
  }} onEscapeKeyDown={event => {
    if (event.isComposing || event.keyCode === 229) event.preventDefault();
  }} footer={<>
    {matches.length > 0 && <span className="target-count muted" role="status">{t('targetResultCount', { count: matches.length })}</span>}
    <Button variant="ghost" disabled={!value} onClick={() => choose('')}>{emptyLabel}</Button>
  </>}>
    <div className="target-filters">
      <label className="member-search">
        <Search size={14} aria-hidden="true" />
        <input ref={search} type="search" className="field-control" role="combobox" aria-label={t('searchTargets')} placeholder={t('searchTargets')} aria-autocomplete="list" aria-expanded={matches.length > 0} aria-controls={matches.length ? listId : undefined} aria-activedescendant={activeId} autoComplete="off" spellCheck={false} value={query} onChange={event => {
          setQuery(event.target.value);
          resetResults();
        }} onKeyDown={navigate} />
      </label>
      {catalog.scopes.length > 0 && <select className="field-control" aria-label={t('targetScope')} value={scope} onChange={event => {
        setScope(event.target.value);
        resetResults();
      }}>
        <option value="">{t('allTargets')}</option>
        {catalog.scopes.map(([key, name]) => <option key={key} value={key}>{name}</option>)}
      </select>}
    </div>
    {matches.length ? <div ref={setScroll} className="target-results" id={listId} role="listbox" aria-label={label}>
      <div style={{ height: rows.getTotalSize() }}>
        {visibleRows.map(({ index, size, start }) => {
          const option = matches[index];
          if (!option) return null;
          return <div key={option.id} id={listId + '-' + index} className="member-row target-option" role="option" aria-selected={option.id === value} aria-posinset={index + 1} aria-setsize={matches.length} data-active={index === activeIndex || undefined} style={{ height: size, transform: 'translateY(' + start + 'px)' }} onClick={() => choose(option.id)}>
            <span className="member-label"><strong title={option.name}>{option.name}</strong><small title={option.details}>{option.details}</small></span>
            {option.id === value && <Check size={16} aria-hidden="true" />}
          </div>;
        })}
      </div>
    </div> : <p className="target-results target-empty muted" role="status">{t('noMatchingTargets')}</p>}
  </Modal>;
}

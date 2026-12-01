import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowDown, ArrowUp, Plus, Search, X } from 'lucide-react';
import { useId, useMemo, useRef, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { groupId, groupNames, groupsInOrder, showProtocol, visibleProfiles } from '../../lib/profiles';
import type { ServerStore } from '../../types/models';
import { Button, IconButton } from '../ui';

function MemberList({ ids, label, render }: { ids: string[]; label: string; render: (id: string, index: number) => ReactNode }) {
  const scroll = useRef<HTMLDivElement>(null);
  const rows = useVirtualizer({ count: ids.length, getScrollElement: () => scroll.current, estimateSize: () => 48, getItemKey: index => ids[index] ?? index, overscan: 5 });
  return <div ref={scroll} className="member-list" role="list" aria-label={label} tabIndex={0}>
    <div style={{ height: rows.getTotalSize(), position: 'relative' }}>
      {rows.getVirtualItems().map(({ index, key, size, start }) => <div className="member-row" key={key} role="listitem" aria-posinset={index + 1} aria-setsize={ids.length} style={{ height: size, transform: 'translateY(' + start + 'px)' }}>
        {ids[index] !== undefined && render(ids[index], index)}
      </div>)}
    </div>
  </div>;
}

export function Members({ ids, onChange, store, exclude, chain = false }: { ids: string[]; onChange: (ids: string[]) => void; store: ServerStore; exclude?: string; chain?: boolean }) {
  const { t } = useTranslation();
  const headingId = useId();
  const [query, setQuery] = useState('');
  const [group, setGroup] = useState('');
  const [checked, setChecked] = useState<Set<string>>(() => new Set());
  const nodes = useMemo(() => new Map(store.servers.map(node => [node.id, node])), [store.servers]);
  const names = useMemo(() => groupNames(store), [store]);
  const groups = useMemo(() => groupsInOrder(store), [store]);
  const available = useMemo(() => {
    const added = new Set(ids);
    return new Set(store.servers.filter(node => node.id !== exclude && node.customRawYaml == null && !added.has(node.id)).map(node => node.id));
  }, [store.servers, ids, exclude]);
  const candidates = useMemo(() => visibleProfiles(store, '', query, 'ORIGINAL')
    .filter(node => available.has(node.id) && (!group || group === 'group:' + groupId(node)))
    .map(node => node.id), [store, query, available, group]);
  const pending = [...checked].filter(id => available.has(id));
  const allMatchesChecked = candidates.length > 0 && candidates.every(id => checked.has(id));
  const selectMatches = () => setChecked(previous => {
    const next = new Set(previous);
    for (const id of candidates) {
      if (allMatchesChecked) next.delete(id);
      else next.add(id);
    }
    return next;
  });
  const move = (index: number, step: number) => {
    const next = [...ids];
    const [id] = next.splice(index, 1);
    if (id === undefined) return;
    next.splice(index + step, 0, id);
    onChange(next);
  };
  const nodeLabel = (id: string) => {
    const node = nodes.get(id);
    const group = node && (names.get(groupId(node)) ?? t('local'));
    const address = node?.address.includes(':') ? '[' + node.address + ']' : node?.address;
    return <span className="member-label">
      <strong title={node?.name ?? id}>{node?.name ?? id}</strong>
      {node && <small>{[showProtocol(node), address && address + ':' + node.port, group].filter(Boolean).join(' · ')}</small>}
    </span>;
  };

  return <section className="full member-editor" aria-labelledby={headingId}>
    <section className="member-pane">
      <h3 id={headingId}>{t('availableMembers')}</h3>
      <div className="member-filters">
        <label className="member-search"><Search size={14} aria-hidden="true" /><input className="field-control" aria-label={t('searchMembers')} placeholder={t('searchMembers')} value={query} onChange={event => setQuery(event.target.value)} /></label>
        <select className="field-control" aria-label={t('group')} value={group} onChange={event => setGroup(event.target.value)}>
          <option value="">{t('allGroups')}</option>
          <option value="group:">{t('local')}</option>
          {groups.map(item => <option value={'group:' + item.id} key={item.id}>{item.name}</option>)}
        </select>
      </div>
      {candidates.length ? <MemberList key={JSON.stringify([group, query])} ids={candidates} label={t('availableMembers')} render={id => <label className="member-option">
        <input type="checkbox" checked={checked.has(id)} onChange={event => {
          const selected = event.target.checked;
          setChecked(previous => {
            const next = new Set(previous);
            if (selected) next.add(id);
            else next.delete(id);
            return next;
          });
        }} />
        {nodeLabel(id)}
      </label>} /> : <p className="member-empty muted">{t('noResults')}</p>}
      <div className="member-actions">
        <Button variant="ghost" disabled={!candidates.length} onClick={selectMatches}>{t(allMatchesChecked ? 'clearMatchingMembers' : 'selectMatchingMembers')}</Button>
        {pending.length > 0 && <Button variant="ghost" onClick={() => setChecked(new Set())}>{t('clear')}</Button>}
        <Button className="member-add" disabled={!pending.length} onClick={() => { onChange([...ids, ...pending]); setChecked(new Set()); }}><Plus size={14} />{t('addMembers', { count: pending.length })}</Button>
      </div>
    </section>
    <section className="member-pane">
      <h3>{t(chain ? 'chainOrder' : 'members')} <span className="muted">{ids.length}</span></h3>
      {chain && <p className="muted">{t('chainOrderHint')}</p>}
      {ids.length ? <MemberList ids={ids} label={t(chain ? 'chainOrder' : 'members')} render={(id, index) => <>
        {chain && <span className="member-hop">{index + 1}</span>}
        {nodeLabel(id)}
        <div className="member-row-actions">
          <IconButton label={t('up')} disabled={index === 0} onClick={() => move(index, -1)}><ArrowUp size={14} /></IconButton>
          <IconButton label={t('down')} disabled={index === ids.length - 1} onClick={() => move(index, 1)}><ArrowDown size={14} /></IconButton>
          <IconButton label={t('delete')} onClick={() => onChange(ids.filter(item => item !== id))}><X size={14} /></IconButton>
        </div>
      </>} /> : <p className="member-empty muted">{t('noMembers')}</p>}
    </section>
  </section>;
}

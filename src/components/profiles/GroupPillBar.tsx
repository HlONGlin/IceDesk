import { Folder, FolderPlus, Globe, Layers3, List, Pencil, RefreshCcw } from 'lucide-react';
import { memo, useEffect, useMemo, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { changeStore } from '../../lib/workspaceActions';
import { groupId, groupsInOrder } from '../../lib/profiles';
import { bytes, dateTime, safeHost } from '../../lib/format';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { ServerStore } from '../../types/models';
import { Button, ContextMenu, IconButton, Menu } from '../ui';

export default memo(function GroupPillBar({ store }: { store: Pick<ServerStore, 'servers' | 'localGroups' | 'subscriptions' | 'groupOrder'> }) {
  const { t } = useTranslation();
  const current = useWorkspace(state => state.group);
  const list = useRef<HTMLDivElement>(null);
  const contextGroupRef = useRef<(typeof groups)[number] | undefined>(undefined);
  const select = (id: string) => {
    const next = id || null;
    const previous = useWorkspace.getState().data?.store.selectedGroupId ?? null;
    useWorkspace.getState().setGroup(next);
    if (previous === next) return;
    void attempt(async () => {
      try { await desktop.selectGroup(next); }
      catch (error) { useWorkspace.getState().setGroup(previous); throw error; }
    }, false);
  };
  const open = useWorkspace(state => state.open);
  const groups = useMemo(() => groupsInOrder(store), [store]);
  const counts = useMemo(() => {
    const totals = new Map<string, number>();
    for (const node of store.servers) {
      const key = groupId(node);
      totals.set(key, (totals.get(key) ?? 0) + 1);
    }
    return totals;
  }, [store.servers]);
  useEffect(() => {
    const viewport = list.current;
    if (!viewport || !current) return;
    const reveal = () => {
      const active = viewport.querySelector('[aria-pressed="true"]');
      if (!active) return;
      const visible = viewport.getBoundingClientRect();
      const pill = active.getBoundingClientRect();
      if (pill.left < visible.left) viewport.scrollLeft += pill.left - visible.left;
      else if (pill.right > visible.right) viewport.scrollLeft += pill.right - visible.right;
    };
    reveal();
    if (typeof ResizeObserver !== 'undefined') {
      const observer = new ResizeObserver(reveal);
      observer.observe(viewport);
      return () => observer.disconnect();
    }
  }, [current]);
  const contextActions = () => {
    const group = contextGroupRef.current;
    if (!group) return [{ label: t('newGroup'), run: () => open({ name: 'groups', id: '' }) }];
    return [
      { label: t('edit'), run: () => open({ name: 'groups', id: group.id }) },
      { label: t('newGroup'), run: () => open({ name: 'groups', id: '' }) },
      ...(group.subscription ? [{ label: t('refresh'), icon: <RefreshCcw size={14} />, run: () => void changeStore(() => desktop.updateSubscriptions(group.id, false)) }] : []),
      { label: t('delete'), run: () => open({ name: 'confirm', text: t('delete') + ' “' + group.name + '”?', confirm: async () => { useWorkspace.getState().setStore(await (group.subscription ? desktop.deleteSubscription(group.id) : desktop.deleteLocalGroup(group.id))); } }) },
    ];
  };
  return <div className="group-row">
    <Button className={'group-pill' + (!current ? ' is-selected' : '')} aria-pressed={!current} onClick={() => select('')}><Layers3 size={14} />{t('all')}<span>{store.servers.length}</span></Button>
    <ContextMenu actions={contextActions}>
      <div ref={list} className="group-list" role="group" aria-label={t('group')} onContextMenuCapture={event => {
        const pill = (event.target as HTMLElement | null)?.closest<HTMLElement>('[data-group-id]');
        contextGroupRef.current = pill ? groups.find(item => item.id === pill.dataset.groupId) : undefined;
      }}>{groups.map(group => {
        const tooltip = [group.name, ...(group.subscription ? [safeHost(group.url), dateTime(group.updatedAt), group.totalBytes ? bytes(group.uploadBytes + group.downloadBytes) + ' / ' + bytes(group.totalBytes) : '', group.expireAt ? dateTime(group.expireAt * 1000) : ''] : [])].filter(Boolean).join(' · ');
        return <button key={group.id} type="button" data-group-id={group.id} className={'button group-pill' + (current === group.id ? ' is-selected' : '')} aria-pressed={current === group.id} title={tooltip}
          draggable onDragStart={event => event.dataTransfer.setData('application/x-icedesk-group', group.id)} onDragOver={event => event.preventDefault()}
          onDrop={event => {
            event.preventDefault();
            const id = event.dataTransfer.getData('application/x-icedesk-group');
            if (!id || id === group.id || !groups.some(item => item.id === id)) return;
            const order = groups.map(item => item.id).filter(item => item !== id);
            order.splice(order.indexOf(group.id), 0, id);
            void changeStore(() => desktop.reorderGroups(order));
          }} onClick={() => select(group.id)}>{group.subscription ? <Globe size={13} /> : <Folder size={13} />}<span className="group-name">{group.name}</span><span>{counts.get(group.id) ?? 0}</span></button>;
      })}</div>
    </ContextMenu>
    <div className="group-actions">
      {groups.length > 0 && <Menu label={t('allGroups')} icon={<List size={16} />} className="compact-menu" contentClassName="group-menu" align="end" arrow={false} actions={groups.map(group => ({
        label: (current === group.id ? '✓ ' : '') + group.name,
        icon: group.subscription ? <Globe size={14} /> : <Folder size={14} />,
        run: () => select(group.id),
      }))} />}
      <IconButton label={t('newGroup')} onClick={() => open({ name: 'groups', id: '' })}><FolderPlus size={16} /></IconButton>
      <IconButton label={t('manageGroups')} onClick={() => open({ name: 'groups', id: current })}><Pencil size={14} /></IconButton>
    </div>
  </div>;
});

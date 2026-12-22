import { ArrowLeft, ArrowRight, Folder, FolderPlus, Globe, Layers3, List, Pencil, RefreshCcw } from 'lucide-react';
import { memo, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { changeStore } from '../../lib/workspaceActions';
import { groupId, groupsInOrder } from '../../lib/profiles';
import { bytes, dateTime, safeHost } from '../../lib/format';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { ServerStore } from '../../types/models';
import { Button, ContextMenu, IconButton, Menu } from '../ui';

type DropTarget = { id: string; edge: 'before' | 'after' };

export default memo(function GroupPillBar({ store }: { store: Pick<ServerStore, 'servers' | 'localGroups' | 'subscriptions' | 'groupOrder'> }) {
  const { t } = useTranslation();
  const current = useWorkspace(state => state.group);
  const list = useRef<HTMLDivElement>(null);
  const contextGroupRef = useRef<(typeof groups)[number] | undefined>(undefined);
  const draggingIdRef = useRef<string | null>(null);
  const dropTargetRef = useRef<DropTarget | null>(null);
  const [draggingId, setDraggingId] = useState<string | null>(null);
  const [dropTarget, setDropTarget] = useState<DropTarget | null>(null);

  const selection = useRef({ pending: 0, confirmed: null as string | null, tail: Promise.resolve() });
  const select = (id: string) => {
    const next = id || null;
    const previous = useWorkspace.getState().data?.store.selectedGroupId ?? null;
    if (previous === next) return;
    const queue = selection.current;
    if (!queue.pending) queue.confirmed = previous;
    queue.pending++;
    useWorkspace.getState().setGroup(next);
    queue.tail = queue.tail.then(async () => {
      await attempt(async () => {
        await desktop.selectGroup(next);
        queue.confirmed = next;
      }, false);
      queue.pending--;
      const state = useWorkspace.getState();
      if (!queue.pending && state.data?.store.selectedGroupId === next && queue.confirmed !== next) {
        state.setGroup(queue.confirmed);
      }
    });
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

  const commitReorder = (order: string[]) => {
    const currentOrder = groups.map(item => item.id);
    if (order.length !== currentOrder.length || order.every((id, index) => id === currentOrder[index])) return;
    void changeStore(() => desktop.reorderGroups(order));
  };

  const moveBy = (id: string, delta: -1 | 1) => {
    const order = groups.map(item => item.id);
    const index = order.indexOf(id);
    const target = index + delta;
    const currentId = order[index];
    const targetId = order[target];
    if (!currentId || !targetId) return;
    order[index] = targetId;
    order[target] = currentId;
    commitReorder(order);
  };

  const clearDrag = () => {
    draggingIdRef.current = null;
    dropTargetRef.current = null;
    setDraggingId(null);
    setDropTarget(null);
  };

  const draggedGroupId = (dataTransfer: DataTransfer) =>
    dataTransfer.getData('application/x-icedesk-group')
    || draggingIdRef.current
    || dataTransfer.getData('text/plain');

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
    const index = groups.findIndex(item => item.id === group.id);
    return [
      { label: t('edit'), run: () => open({ name: 'groups', id: group.id }) },
      { label: t('newGroup'), run: () => open({ name: 'groups', id: '' }) },
      ...(groups.length > 1 ? [
        { label: t('moveLeft'), icon: <ArrowLeft size={14} />, disabled: index <= 0, run: () => moveBy(group.id, -1) },
        { label: t('moveRight'), icon: <ArrowRight size={14} />, disabled: index < 0 || index >= groups.length - 1, run: () => moveBy(group.id, 1) },
      ] : []),
      ...(group.subscription ? [{ label: t('refresh'), icon: <RefreshCcw size={14} />, run: () => void changeStore(() => desktop.updateSubscriptions(group.id, false)) }] : []),
      { label: t('delete'), run: () => open({ name: 'confirm', text: t('delete') + ' “' + group.name + '”?', confirm: async () => { useWorkspace.getState().setStore(await (group.subscription ? desktop.deleteSubscription(group.id) : desktop.deleteLocalGroup(group.id))); } }) },
    ];
  };

  return <div className="group-row">
    <Button className={'group-pill' + (!current ? ' is-selected' : '')} aria-pressed={!current} onClick={() => select('')}><Layers3 size={14} />{t('all')}<span>{store.servers.length}</span></Button>
    <ContextMenu actions={contextActions}>
      <div
        ref={list}
        className="group-list"
        role="group"
        aria-label={t('group')}
        onWheel={event => {
          const viewport = list.current;
          if (!viewport || viewport.scrollWidth <= viewport.clientWidth) return;
          if (Math.abs(event.deltaY) > Math.abs(event.deltaX) && event.deltaY !== 0) {
            event.preventDefault();
            viewport.scrollLeft += event.deltaY;
          }
        }}
        onDragOver={event => {
          if (!draggingIdRef.current && !event.dataTransfer.types.includes('application/x-icedesk-group')) return;
          event.preventDefault();
          event.dataTransfer.dropEffect = 'move';
        }}
        onDrop={event => {
          if ((event.target as HTMLElement | null)?.closest('[data-group-id]')) return;
          event.preventDefault();
          const id = draggedGroupId(event.dataTransfer);
          clearDrag();
          if (!id || !groups.some(item => item.id === id)) return;
          const order = groups.map(item => item.id).filter(item => item !== id);
          order.push(id);
          commitReorder(order);
        }}
        onContextMenuCapture={event => {
          const pill = (event.target as HTMLElement | null)?.closest<HTMLElement>('[data-group-id]');
          contextGroupRef.current = pill ? groups.find(item => item.id === pill.dataset.groupId) : undefined;
        }}
      >{groups.map(group => {
        const tooltip = [group.name, ...(group.subscription ? [safeHost(group.url), dateTime(group.updatedAt), group.totalBytes ? bytes(group.uploadBytes + group.downloadBytes) + ' / ' + bytes(group.totalBytes) : '', group.expireAt ? dateTime(group.expireAt * 1000) : ''] : [])].filter(Boolean).join(' · ');
        const isDropBefore = dropTarget?.id === group.id && dropTarget.edge === 'before';
        const isDropAfter = dropTarget?.id === group.id && dropTarget.edge === 'after';
        return <button
          key={group.id}
          type="button"
          data-group-id={group.id}
          className={
            'button group-pill'
            + (current === group.id ? ' is-selected' : '')
            + (draggingId === group.id ? ' is-dragging' : '')
            + (isDropBefore ? ' is-drop-before' : '')
            + (isDropAfter ? ' is-drop-after' : '')
          }
          aria-pressed={current === group.id}
          title={tooltip}
          draggable
          onDragStart={event => {
            draggingIdRef.current = group.id;
            setDraggingId(group.id);
            event.dataTransfer.effectAllowed = 'move';
            event.dataTransfer.setData('application/x-icedesk-group', group.id);
            event.dataTransfer.setData('text/plain', group.id);
          }}
          onDragEnd={clearDrag}
          onDragOver={event => {
            if (!draggingIdRef.current && !event.dataTransfer.types.includes('application/x-icedesk-group')) return;
            event.preventDefault();
            event.dataTransfer.dropEffect = 'move';
            if (draggingIdRef.current === group.id) {
              setDropTarget(null);
              return;
            }
            const rect = event.currentTarget.getBoundingClientRect();
            const edge: 'before' | 'after' = event.clientX >= rect.left + rect.width / 2 ? 'after' : 'before';
            dropTargetRef.current = { id: group.id, edge };
            setDropTarget(prev => (prev?.id === group.id && prev.edge === edge ? prev : { id: group.id, edge }));
          }}
          onDrop={event => {
            event.preventDefault();
            event.stopPropagation();
            const id = draggedGroupId(event.dataTransfer);
            const rect = event.currentTarget.getBoundingClientRect();
            const tracked = dropTargetRef.current?.id === group.id ? dropTargetRef.current.edge : null;
            const after = event.clientX === 0 && tracked ? tracked === 'after' : event.clientX >= rect.left + rect.width / 2;
            clearDrag();
            if (!id || id === group.id || !groups.some(item => item.id === id)) return;
            const order = groups.map(item => item.id).filter(item => item !== id);
            const targetIndex = order.indexOf(group.id);
            if (targetIndex < 0) return;
            order.splice(after ? targetIndex + 1 : targetIndex, 0, id);
            commitReorder(order);
          }}
          onClick={() => select(group.id)}
        >{group.subscription ? <Globe size={13} /> : <Folder size={13} />}<span className="group-name">{group.name}</span><span>{counts.get(group.id) ?? 0}</span></button>;
      })}</div>
    </ContextMenu>
    <div className="group-actions">
      {groups.length > 0 && <Menu label={t('allGroups')} icon={<List size={15} />} className="compact-menu" contentClassName="group-menu" align="end" arrow={false} actions={groups.map(group => ({
        label: group.name,
        icon: group.subscription ? <Globe size={14} /> : <Folder size={14} />,
        checked: current === group.id,
        run: () => select(group.id),
      }))} />}
      <IconButton label={t('newGroup')} onClick={() => open({ name: 'groups', id: '' })}><FolderPlus size={15} /></IconButton>
      <IconButton label={t('manageGroups')} onClick={() => open({ name: 'groups', id: current })}><Pencil size={14} /></IconButton>
    </div>
  </div>;
});

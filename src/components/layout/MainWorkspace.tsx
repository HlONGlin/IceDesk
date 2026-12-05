import { Panel, PanelGroup, PanelResizeHandle } from 'react-resizable-panels';
import { useTranslation } from 'react-i18next';
import { attempt, useWorkspace } from '../../stores/workspace';
import { changeWorkspace } from '../../lib/workspaceActions';
import type { Bootstrap } from '../../types/ipc';
import GroupPillBar from '../profiles/GroupPillBar';
import ProfileToolbar from '../profiles/ProfileToolbar';
import ProfileTable from '../profiles/ProfileTable';
import BulkTestOverlay from '../profiles/BulkTestOverlay';
import InspectorPanel from '../inspector/InspectorPanel';
import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';

export default memo(function MainWorkspace({ data }: { data: Bootstrap }) {
  const { t } = useTranslation();
  const desk = data.desktopSettings;
  const stacked = desk.layoutMode === 'VERTICAL';
  const ratioKey = stacked ? 'verticalSplitRatio' : 'splitRatio';
  const defaultRatio = desk[ratioKey];
  const resizeTimers = useRef<Partial<Record<typeof ratioKey, ReturnType<typeof setTimeout>>>>({});
  const [fitRequest, setFitRequest] = useState(0);
  const requestFit = useCallback(() => setFitRequest(count => count + 1), []);
  const { servers, subscriptions, localGroups, groupOrder } = data.store;
  const listData = useMemo(() => ({ servers, subscriptions, localGroups, groupOrder }), [servers, subscriptions, localGroups, groupOrder]);
  useEffect(() => {
    const timers = resizeTimers.current;
    return () => Object.values(timers).forEach(timer => clearTimeout(timer));
  }, []);
  const profiles = <section className="workspace-card profiles-panel" aria-label={t('nodes')}>
    <GroupPillBar store={listData} /><ProfileToolbar store={listData} columns={desk.visibleColumns} onFit={requestFit} /><ProfileTable data={data} fitRequest={fitRequest} compact={stacked} /><BulkTestOverlay />
  </section>;
  const monitor = <InspectorPanel data={data} />;
  return <main className={'workspace-wrap' + (stacked ? ' stacked-workspace' : '')}>{desk.layoutMode === 'LIST_ONLY' ? profiles : <PanelGroup key={desk.layoutMode} direction={stacked ? 'vertical' : 'horizontal'} onLayout={layout => {
    const ratio = (layout[0] ?? defaultRatio * 100) / 100;
    const current = useWorkspace.getState().data?.desktopSettings[ratioKey] ?? defaultRatio;
    clearTimeout(resizeTimers.current[ratioKey]);
    if (Math.abs(ratio - current) > .004) {
      resizeTimers.current[ratioKey] = setTimeout(() => void attempt(() => changeWorkspace({ [ratioKey]: ratio }), false), 200);
    }
  }}><Panel minSize={28} defaultSize={defaultRatio * 100}>{profiles}</Panel>
    <PanelResizeHandle aria-label={t('resizePanels')} className={'split-handle' + (stacked ? ' stacked' : '')}><i aria-hidden="true" /></PanelResizeHandle><Panel minSize={24} defaultSize={(1 - defaultRatio) * 100}>{monitor}</Panel>
  </PanelGroup>}</main>;
});

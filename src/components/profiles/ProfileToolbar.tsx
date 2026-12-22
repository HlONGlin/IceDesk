import { Check, ChevronsLeftRight, Columns3, Gauge, ListOrdered, Search, X, Zap } from 'lucide-react';
import { memo, useDeferredValue, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { changeWorkspace } from '../../lib/workspaceActions';
import { columnIds, visibleProfileColumns, visibleProfiles } from '../../lib/profiles';
import { attempt, useWorkspace, withTestMeasurements } from '../../stores/workspace';
import type { GroupSort, ServerStore } from '../../types/models';
import { Button, IconButton, Menu } from '../ui';
import { runTest, testActions } from './profileActions';

export default memo(function ProfileToolbar({ store, columns, onFit }: { store: Pick<ServerStore, 'servers' | 'localGroups' | 'subscriptions'>; columns: string[]; onFit: () => void }) {
  const { t } = useTranslation();
  const search = useWorkspace(state => state.search);
  const deferredSearch = useDeferredValue(search);
  const effectiveSearch = search ? deferredSearch : '';
  const sort = useWorkspace(state => state.sort);
  const selected = useWorkspace(state => state.selected);
  const group = useWorkspace(state => state.group);
  const testCancelling = useWorkspace(state => state.testCancelling);
  const sortMeasurements = useWorkspace(state => state.sort === 'LATENCY' ? state.testMeasurements : undefined);
  const coreReady = useWorkspace(state => state.runtime?.coreReady);
  const visible = visibleProfileColumns(columns);
  const ids = useMemo(() => visibleProfiles(withTestMeasurements(store, sortMeasurements), group, effectiveSearch, sort).map(node => node.id), [store, group, effectiveSearch, sort, sortMeasurements]);
  const selection = useMemo(() => {
    const inView = new Set(ids);
    return selected.filter(id => inView.has(id));
  }, [ids, selected]);
  const disabled = testCancelling || !coreReady || !ids.length;
  return <div className="profile-toolbar"><label className="searchbox"><Search size={14} /><input type="search" aria-label={t('search')} value={search} placeholder={t('search')} onChange={event => useWorkspace.setState({ search: event.target.value })} onKeyDown={event => { if (event.key === 'Escape') { useWorkspace.setState({ search: '' }); event.currentTarget.blur(); } }} />{search && <IconButton label={t('clearSearch')} onClick={() => useWorkspace.setState({ search: '' })}><X size={13} /></IconButton>}</label>
    <div className="toolbar-actions"><IconButton label={t('fit')} onClick={onFit}><ChevronsLeftRight size={15} /></IconButton>
      <Menu className="compact-menu" icon={<Columns3 size={15} />} label={t('columns')} arrow={false} actions={() => columnIds.map(id => ({ label: id === 'row' ? '#' : t(id), icon: visible.includes(id) ? <Check size={14} /> : <span className="menu-check-spacer" aria-hidden="true" />, disabled: id === 'alias', run: () => void attempt(() => changeWorkspace({ visibleColumns: visible.includes(id) ? visible.filter(entry => entry !== id) : [...visible, id] })) }))} />
      <Menu className="compact-menu" icon={<ListOrdered size={15} />} label={t('sort')} arrow={false} actions={() => ([['ORIGINAL', 'original'], ['NAME', 'name'], ['LATENCY', 'latency']] as [GroupSort, string][]).map(([value, label]) => ({ label: t(label), icon: sort === value ? <Check size={14} /> : <span className="menu-check-spacer" aria-hidden="true" />, run: () => { if (useWorkspace.getState().sort !== value) useWorkspace.setState({ sort: value }); } }))} />
      <Button className="test-button" title={t('testAllDelay')} disabled={disabled} onClick={() => void runTest('delay', ids)}><Zap size={14} />{t('realDelay')}</Button>
      <IconButton label={t('testAllCombined')} disabled={disabled} onClick={() => void runTest('combined', ids)}><Gauge size={15} /></IconButton>
      <Menu className="compact-menu" label={t('nodeTests')} actions={() => testActions(t, selection, ids)} />
    </div></div>;
});

import { useTranslation } from 'react-i18next';
import { useWorkspace, type InspectorTab } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import LogsView from './LogsView';
import ProxiesView from './ProxiesView';
import ConnectionsView from './ConnectionsView';

const tabs: InspectorTab[] = ['logs', 'proxies', 'connections'];

export default function InspectorPanel({ data }: { data: Bootstrap }) {
  const { t } = useTranslation();
  const tab = useWorkspace(state => state.tab);
  const running = useWorkspace(state => state.runtime?.running ?? false);
  const count = useWorkspace(state => state.connections?.connections?.length ?? 0);
  return <section className="workspace-card inspector-panel" aria-label={t('monitor')}>
    <nav className="inspector-tabs" aria-label={t('monitor')}>
      {tabs.map(item => <button key={item} type="button" aria-pressed={tab === item} onClick={() => useWorkspace.setState({ tab: item })}>{t(item)}{item === 'connections' && count > 0 && <span>{count}</span>}</button>)}
    </nav>
    {tab === 'logs' && <LogsView />}
    {tab === 'proxies' && <ProxiesView running={running} />}
    {tab === 'connections' && <ConnectionsView data={data} running={running} />}
  </section>;
}

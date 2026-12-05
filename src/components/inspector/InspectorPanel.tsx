import { Cable, Network, SquareTerminal, type LucideIcon } from 'lucide-react';
import { memo } from 'react';
import { useTranslation } from 'react-i18next';
import { useWorkspace, type InspectorTab } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import LogsView from './LogsView';
import ProxiesView from './ProxiesView';
import ConnectionsView from './ConnectionsView';

const tabs: InspectorTab[] = ['logs', 'proxies', 'connections'];
const icons: Record<InspectorTab, LucideIcon> = { logs: SquareTerminal, proxies: Network, connections: Cable };

export default memo(function InspectorPanel({ data }: { data: Bootstrap }) {
  const { t } = useTranslation();
  const tab = useWorkspace(state => state.tab);
  const running = useWorkspace(state => state.runtime?.running ?? false);
  const count = useWorkspace(state => state.connections?.connections?.length ?? 0);
  return <section className="workspace-card inspector-panel" aria-label={t('monitor')}>
    <div className="inspector-head">
      <nav className="inspector-tabs" aria-label={t('monitor')}>
        {tabs.map(item => {
          const Icon = icons[item];
          return <button key={item} type="button" aria-pressed={tab === item} onClick={() => useWorkspace.setState({ tab: item })}><Icon size={14} />{t(item)}{item === 'connections' && count > 0 && <span>{count}</span>}</button>;
        })}
      </nav>
      <span className={'inspector-live' + (running ? ' is-on' : '')} title={t(running ? 'running' : 'stopped')}><i /></span>
    </div>
    {tab === 'logs' && <LogsView />}
    {tab === 'proxies' && <ProxiesView running={running} />}
    {tab === 'connections' && <ConnectionsView data={data} running={running} />}
  </section>;
}, (prev, next) =>
  prev.data.desktopSettings.routingProfiles === next.data.desktopSettings.routingProfiles
  && prev.data.desktopSettings.activeRoutingProfileId === next.data.desktopSettings.activeRoutingProfileId
);

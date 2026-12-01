import { useEffect, useState } from 'react';
import { Cable, ChevronsLeftRight, Search } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { bytes } from '../../lib/format';
import { desktop } from '../../lib/tauri';
import { copy } from '../../lib/workspaceActions';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { Bootstrap, ClashConnection } from '../../types/ipc';
import type { RouteAction, RoutingRule } from '../../types/models';
import { Button, ContextMenu, Empty, IceSwitch, IconButton } from '../ui';

export default function ConnectionsView({ data, running }: { data: Bootstrap; running: boolean }) {
  const { t } = useTranslation();
  const snapshot = useWorkspace(state => state.connections);
  const [auto, setAuto] = useState(true);
  const [term, setTerm] = useState('');
  const [fit, setFit] = useState(false);
  const [selection, setSelection] = useState<ClashConnection>();
  useEffect(() => {
    if (!running || !auto) return;
    void attempt(() => desktop.showConnections(true), false);
    return () => { void desktop.showConnections(false).catch(() => {}); };
  }, [auto, running]);
  const list = running ? snapshot?.connections ?? [] : [];
  const query = term.trim().toLowerCase();
  const filtered = list.filter(row => !query || [row.metadata.host, row.metadata.destinationIP, row.metadata.process, row.metadata.processPath, row.rule, row.rulePayload].some(value => value?.toLowerCase().includes(query)));
  const addRule = async (row: ClashConnection, action: RouteAction) => {
    const host = row.metadata.host;
    const ip = row.metadata.destinationIP;
    if (!host && !ip) return;
    const state = useWorkspace.getState();
    const settings = state.data?.desktopSettings ?? data.desktopSettings;
    const rule: RoutingRule = { id: crypto.randomUUID(), name: host || ip || '', enabled: true, action, domains: host ? ['full:' + host] : [], ips: !host && ip ? [ip] : [], port: '', source: [], sourcePort: '', network: '', protocols: [] };
    state.setSnapshot(await desktop.saveRouting(settings.routingProfiles.map(profile => profile.id === settings.activeRoutingProfileId ? { ...profile, rules: [rule, ...profile.rules] } : profile)));
    state.toast({ level: 'success', title: 'saved' });
  };
  return <div className="inspector-body">
    <div className="inspector-toolbar">
      <label className="searchbox"><Search size={14} /><input type="search" aria-label={t('searchConnections')} placeholder={t('searchConnections')} value={term} onChange={event => setTerm(event.target.value)} /></label>
      <IconButton label={t('fit')} aria-pressed={fit} onClick={() => setFit(!fit)}><ChevronsLeftRight size={15} /></IconButton>
      <Button disabled={!list.length} onClick={() => useWorkspace.getState().open({ name: 'confirm', text: t('disconnectAll') + '?', confirm: desktop.disconnectAll })}>{t('disconnectAll')}</Button>
      <IceSwitch checked={auto} label={t('autoRefresh')} onChange={setAuto} />
    </div>
    <div className="connections-summary"><span>{t('connections')} · {list.length}</span><span>↑ {bytes(snapshot?.uploadTotal)}</span><span>↓ {bytes(snapshot?.downloadTotal)}</span></div>
    {!filtered.length ? <Empty icon={<Cable size={24} />} title={t(query && list.length ? 'noResults' : 'noConnections')} /> : <div className="inspector-scroll"><table className={'inspector-table' + (fit ? ' fit' : '')}><thead><tr>{['host', 'chain', 'rule', 'network', 'inbound', 'process', 'bytes', 'duration'].map(key => <th key={key}>{t(key)}</th>)}</tr></thead><tbody>{filtered.map(row => {
      const m = row.metadata;
      const host = m.host || m.destinationIP || '';
      const address = (host.includes(':') ? '[' + host + ']' : host) + (m.destinationPort ? ':' + m.destinationPort : '');
      const duration = Math.max(0, Math.floor((Date.now() - Date.parse(row.start)) / 1000));
      return <ContextMenu key={row.id} actions={[
        { label: t('disconnect'), run: () => void attempt(() => desktop.disconnect(row.id)) },
        { label: t('copyHost'), disabled: !host, run: () => void attempt(() => copy(host)) },
        { label: t('addRule'), disabled: !host, children: ([['DIRECT', 'direct'], ['PROXY', 'proxy'], ['BLOCK', 'block']] as const).map(([action, label]) => ({ label: t(label), run: () => void attempt(() => addRule(row, action)) })) },
      ]}><tr aria-selected={selection?.id === row.id}><td><button type="button" onClick={() => setSelection(selection?.id === row.id ? undefined : row)}>{address || '—'}</button></td><td>{row.chains.join(' → ')}</td><td>{[row.rule, row.rulePayload].filter(Boolean).join(' · ')}</td><td>{m.network}</td><td>{m.type}</td><td title={m.processPath}>{m.process || m.processPath || '—'}</td><td>↑ {bytes(row.upload)} ↓ {bytes(row.download)}</td><td>{Number.isFinite(duration) ? duration + ' s' : '—'}</td></tr></ContextMenu>;
    })}</tbody></table></div>}
    {selection && <div className="connection-detail"><Button variant="ghost" onClick={() => setSelection(undefined)}>{t('close')}</Button><dl>{Object.entries(selection.metadata).filter(([, value]) => value != null && value !== '').map(([key, value]) => <div key={key}><dt>{t(key)}</dt><dd>{String(value)}</dd></div>)}</dl></div>}
  </div>;
}

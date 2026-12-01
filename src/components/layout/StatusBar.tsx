import { ArrowDown, ArrowUp, Cable, ChevronDown, Radio, Route, ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { routeName } from '../../i18n';
import { bytes } from '../../lib/format';
import { desktop } from '../../lib/tauri';
import { changeCore, copy } from '../../lib/workspaceActions';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { Bootstrap, RuntimeStatus } from '../../types/ipc';
import type { SystemProxyMode } from '../../types/models';
import { IceSwitch, Menu } from '../ui';

const modes: Record<SystemProxyMode, string> = { CLEAR: 'clearProxy', AUTO: 'autoProxy', UNCHANGED: 'unchangedProxy', PAC: 'pacProxy' };
export default function StatusBar({ data }: { data: Bootstrap }) {
  const { t } = useTranslation();
  const runtime = useWorkspace(state => state.runtime) ?? data.runtimeStatus;
  const traffic = useWorkspace(state => state.traffic);
  const coreOperation = useWorkspace(state => state.coreOperation);
  const { appSettings: settings, desktopSettings } = data;
  const hasPort = settings.socksEnabled || settings.httpEnabled;
  const ports = desktopSettings.mixedPortEnabled && hasPort ? t('mixedPort') + ' ' + settings.socksPort : [settings.socksEnabled && 'SOCKS ' + settings.socksPort, settings.httpEnabled && 'HTTP ' + settings.httpPort].filter(Boolean).join(' / ');
  const portDetails = [ports, runtime.controllerPort && 'Controller ' + runtime.controllerPort].filter(Boolean).join(' · ');
  const run = (action: () => Promise<RuntimeStatus>) => void attempt(async () => useWorkspace.setState({ runtime: await action() }));
  const toggleTun = (enabled: boolean) => {
    if (enabled && !data.wintunReady) { useWorkspace.getState().toast({ level: 'warning', title: 'tundll' }); return; }
    if (enabled && !data.isAdmin) { useWorkspace.getState().open({ name: 'confirm', text: t('tunelevate'), confirm: () => desktop.restartElevated(true) }); return; }
    void changeCore('tun', () => desktop.setTun(enabled));
  };
  const node = data.store.servers.find(node => node.id === runtime.activeServerId);
  return <footer className="status-bar" aria-label={t('status')}>
    <div className="status-port" title={portDetails}><Menu label={ports || '—'} icon={<Cable size={15} />} actions={hasPort ? ([['PowerShell', 'powershell'], ['CMD', 'cmd'], ['Bash', 'bash']] as const).map(([label, shell]) => ({ label, run: () => void attempt(async () => {
      await desktop.copyTerminalProxy(shell);
      useWorkspace.getState().toast({ level: 'success', title: 'copied' });
    }) })) : []} /><span className="lan-label" title={settings.allowLan ? t('lanOn') : t('lanOff')}>LAN <i className={'status-dot' + (settings.allowLan ? ' active' : '')} /></span></div>
    <div className="status-tun"><ShieldCheck size={14} /><span>TUN</span><IceSwitch label="TUN" checked={runtime.tunEnabled} onChange={toggleTun} disabled={Boolean(coreOperation) || !runtime.coreReady || !data.store.selectedId} /></div>
    <label className="status-select" title={t('systemProxy')}><select aria-label={t('systemProxy')} value={runtime.systemProxyMode} onChange={event => run(() => desktop.setProxyMode(event.target.value as SystemProxyMode))}>{Object.entries(modes).map(([mode,label]) => <option key={mode} value={mode} disabled={!runtime.running && (mode === 'AUTO' || mode === 'PAC')}>{t(label)}</option>)}</select><ChevronDown size={12} /></label>
    <label className="status-select route-select" title={t('routing')}><Route size={14} /><select aria-label={t('routing')} value={desktopSettings.activeRoutingProfileId} onChange={event => void attempt(async () => useWorkspace.getState().setSnapshot(await desktop.activateRouting(event.target.value)))}>{desktopSettings.routingProfiles.map(profile => <option key={profile.id} value={profile.id}>{routeName(profile, t)}</option>)}</select><ChevronDown size={12} /></label>
    <div className="status-active" title={runtime.lastError ?? runtime.activeServerName ?? t('noActive')}><i className={'status-dot' + (runtime.running ? ' active' : '')} /><span>{runtime.activeServerName ?? t('noActive')}</span>{settings.showPublicIp && node?.exitIpInfo && <button className="exit-ip" type="button" onClick={() => void attempt(() => copy(node.exitIpInfo!))}>{node.exitIpInfo}</button>}</div>
    {settings.showTrafficStats && <div className="traffic-block"><Radio size={15} /><div><span>{t('proxy')} <ArrowUp size={11} />{bytes(traffic?.proxyUp)}/s <ArrowDown size={11} />{bytes(traffic?.proxyDown)}/s</span><span>{t('direct')} <ArrowUp size={11} />{bytes(traffic?.directUp)}/s <ArrowDown size={11} />{bytes(traffic?.directDown)}/s</span></div></div>}
  </footer>;
}

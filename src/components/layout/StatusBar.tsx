import { ArrowDown, ArrowUp, Cable, ChevronDown, Globe, LoaderCircle, Route, ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { errorMessage, routeName } from '../../i18n';
import { bytes } from '../../lib/format';
import { desktop } from '../../lib/tauri';
import { changeCore, copy } from '../../lib/workspaceActions';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { Bootstrap, RuntimeStatus } from '../../types/ipc';
import type { SystemProxyMode } from '../../types/models';
import { IceSwitch, Menu } from '../ui';

const modes: Record<SystemProxyMode, string> = { CLEAR: 'clearProxy', AUTO: 'autoProxy', UNCHANGED: 'unchangedProxy', PAC: 'pacProxy' };

function TrafficRates() {
  const { t } = useTranslation();
  const traffic = useWorkspace(state => state.traffic);
  return <div className="traffic-block">
    <div className="traffic-col"><span className="traffic-label">{t('proxy')}</span><span className="up"><ArrowUp size={11} />{bytes(traffic?.proxyUp)}/s</span><span className="down"><ArrowDown size={11} />{bytes(traffic?.proxyDown)}/s</span></div>
    <div className="traffic-col direct"><span className="traffic-label">{t('direct')}</span><span className="up"><ArrowUp size={11} />{bytes(traffic?.directUp)}/s</span><span className="down"><ArrowDown size={11} />{bytes(traffic?.directDown)}/s</span></div>
  </div>;
}

export default function StatusBar({ data }: { data: Bootstrap }) {
  const { t } = useTranslation();
  const runtime = useWorkspace(state => state.runtime) ?? data.runtimeStatus;
  const measuredIp = useWorkspace(state => runtime.activeServerId ? state.testMeasurements.get(runtime.activeServerId) : undefined);
  const coreOperation = useWorkspace(state => state.coreOperation);
  const { appSettings: settings, desktopSettings } = data;
  const tunEnabled = runtime.running && runtime.tunEnabled;
  const tunSwitchDisabled = Boolean(coreOperation) || (!tunEnabled && (!runtime.coreReady || !data.store.selectedId));
  const applyingTun = coreOperation === 'tun';
  const savedTunInactive = desktopSettings.tunEnabled && !tunEnabled;
  const hasPort = settings.socksEnabled || settings.httpEnabled;
  const ports = desktopSettings.mixedPortEnabled && hasPort ? t('mixedPort') + ' ' + settings.socksPort : [settings.socksEnabled && 'SOCKS ' + settings.socksPort, settings.httpEnabled && 'HTTP ' + settings.httpPort].filter(Boolean).join(' / ');
  const portDetails = [ports, runtime.controllerPort && 'Controller ' + runtime.controllerPort].filter(Boolean).join(' · ');
  const run = (action: () => Promise<RuntimeStatus>) => void attempt(async () => useWorkspace.setState({ runtime: await action() }));
  const toggleTun = (enabled: boolean) => {
    void changeCore('tun', async () => {
      try {
        const status = await desktop.setTun(enabled);
        const state = useWorkspace.getState();
        if (state.data) state.setDesktop({ ...state.data.desktopSettings, tunEnabled: status.tunEnabled });
        return status;
      } catch (error) {
        if (!enabled || error !== 'TunNeedsElevation') throw error;
        useWorkspace.getState().open({
          name: 'confirm', text: t('tunelevate'),
          confirm: async () => {
            try { await desktop.restartElevated(true); }
            catch (error) { if (error !== 'The operation was cancelled') throw error; }
          },
        });
        return useWorkspace.getState().runtime ?? runtime;
      }
    });
  };
  const node = data.store.servers.find(node => node.id === runtime.activeServerId);
  const exitIp = measuredIp && 'exitIpInfo' in measuredIp ? measuredIp.exitIpInfo : node?.exitIpInfo;
  return <footer className="status-bar" aria-label={t('status')}>
    <div className="status-chip status-port" title={portDetails}><Menu label={ports || '—'} icon={<Cable size={14} />} actions={hasPort ? ([['PowerShell', 'powershell'], ['CMD', 'cmd'], ['Bash', 'bash']] as const).map(([label, shell]) => ({ label, run: () => void attempt(async () => {
      await desktop.copyTerminalProxy(shell);
      useWorkspace.getState().toast({ level: 'success', title: 'copied' });
    }) })) : []} /><span className="lan-label" title={settings.allowLan ? t('lanOn') : t('lanOff')}>LAN <i className={'status-dot' + (settings.allowLan ? ' active' : '')} /></span></div>
    <div className={'status-chip status-tun' + (tunEnabled ? ' is-on' : '')} aria-busy={applyingTun}>
      {applyingTun ? <LoaderCircle size={14} className="spinning" aria-label={t('tunApplying')} /> : <ShieldCheck size={14} />}
      {savedTunInactive ? <Menu label="TUN" actions={[{ label: t('clearSavedTun'), run: () => toggleTun(false), disabled: Boolean(coreOperation) }]} /> : <span>TUN</span>}
      <IceSwitch label="TUN" checked={tunEnabled} onChange={toggleTun} disabled={tunSwitchDisabled} />
    </div>
    <label className={'status-chip status-select' + (runtime.systemProxyMode === 'AUTO' || runtime.systemProxyMode === 'PAC' ? ' is-on' : '')} title={t('systemProxy')}><Globe size={14} /><select aria-label={t('systemProxy')} value={runtime.systemProxyMode} onChange={event => run(() => desktop.setProxyMode(event.target.value as SystemProxyMode))}>{Object.entries(modes).map(([mode,label]) => <option key={mode} value={mode} disabled={!runtime.running && (mode === 'AUTO' || mode === 'PAC')}>{t(label)}</option>)}</select><ChevronDown size={12} /></label>
    <label className="status-chip status-select route-select" title={t('routing')}><Route size={14} /><select aria-label={t('routing')} value={desktopSettings.activeRoutingProfileId} onChange={event => void attempt(async () => useWorkspace.getState().setSnapshot(await desktop.activateRouting(event.target.value)))}>{desktopSettings.routingProfiles.map(profile => <option key={profile.id} value={profile.id}>{routeName(profile, t)}</option>)}</select><ChevronDown size={12} /></label>
    <div className={'status-active' + (runtime.running ? ' is-on' : '')} title={runtime.lastError ? errorMessage(runtime.lastError, t) : runtime.activeServerName ?? t('noActive')}><i className={'status-dot pulse' + (runtime.running ? ' active' : '')} /><span>{runtime.activeServerName ?? t('noActive')}</span>{settings.showPublicIp && exitIp && <button className="exit-ip" type="button" onClick={() => void attempt(() => copy(exitIp))}>{exitIp}</button>}</div>
    {settings.showTrafficStats && <TrafficRates />}
  </footer>;
}

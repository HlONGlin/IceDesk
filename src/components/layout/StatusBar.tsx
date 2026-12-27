import { enginePresentation, runtimePresentation } from '../../lib/runtimePresentation';
import { ArrowDown, ArrowUp, Cable, ChevronDown, Cpu, GitMerge, Globe, LoaderCircle, Lock, Route, ShieldCheck } from 'lucide-react';
import { memo } from 'react';
import { useTranslation } from 'react-i18next';
import { errorMessage, isElevationError, routeName } from '../../i18n';
import { bytes } from '../../lib/format';
import { desktop } from '../../lib/tauri';
import { changeCore, copy } from '../../lib/workspaceActions';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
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

export default memo(function StatusBar({ data }: { data: Bootstrap }) {
  const { t } = useTranslation();
  const runtime = useWorkspace(state => state.runtime) ?? data.runtimeStatus;
  const presentation = runtimePresentation(runtime);
  const activatingId = useWorkspace(state => state.activatingId);
  const measuredIp = useWorkspace(state => runtime.activeServerId ? state.testMeasurements.get(runtime.activeServerId) : undefined);
  const coreOperation = useWorkspace(state => state.coreOperation);
  const { appSettings: settings, desktopSettings } = data;
  const tunEnabled = runtime.running && runtime.tunEnabled;
  const tunReason = coreOperation ? t('tunBusy') : tunEnabled ? undefined
    : !runtime.coreReady ? t('tunNoCore') : !data.store.selectedId ? t('tunNoNode') : undefined;
  const applyingTun = coreOperation === 'tun';
  const savedTunInactive = desktopSettings.tunEnabled && !tunEnabled;
  const activeAppLocks = (desktopSettings.appLocksEnabled ?? true)
    ? (desktopSettings.appLocks ?? []).filter(rule => rule.enabled).length
    : 0;
  const engine = enginePresentation(t, runtime, desktopSettings.coreEngineMode);
  const hasPort = settings.socksEnabled || settings.httpEnabled;
  const ports = desktopSettings.mixedPortEnabled && hasPort ? t('mixedPort') + ' ' + settings.socksPort : [settings.socksEnabled && 'SOCKS ' + settings.socksPort, settings.httpEnabled && 'HTTP ' + settings.httpPort].filter(Boolean).join(' / ');
  const portDetails = [ports, runtime.controllerPort && 'Controller ' + runtime.controllerPort].filter(Boolean).join(' · ');
  const toggleTun = (enabled: boolean) => {
    void changeCore('tun', async () => {
      try {
        const status = await desktop.setTun(enabled);
        const state = useWorkspace.getState();
        if (state.data) state.setDesktop({ ...state.data.desktopSettings, tunEnabled: status.tunEnabled });
        return status;
      } catch (error) {
        if (!enabled || !isElevationError(error)) throw error;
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
  const displayId = activatingId ?? runtime.activeServerId;
  const node = data.store.servers.find(node => node.id === displayId);
  const activeName = presentation.mode === 'standalone' ? t(presentation.modeKey) : activatingId ? (node?.name ?? runtime.activeServerName) : runtime.activeServerName;
  const exitIp = presentation.mode !== 'standalone' && !activatingId && (measuredIp && 'exitIpInfo' in measuredIp ? measuredIp.exitIpInfo : node?.exitIpInfo);
  return <footer className="status-bar" aria-label={t('status')}>
    <div className="status-chip status-port" title={portDetails}><Menu label={ports || '—'} icon={<Cable size={14} />} actions={() => hasPort ? ([['PowerShell', 'powershell'], ['CMD', 'cmd'], ['Bash', 'bash']] as const).map(([label, shell]) => ({ label, run: () => void attempt(async () => {
      await desktop.copyTerminalProxy(shell);
      useWorkspace.getState().toast({ level: 'success', title: 'copied' });
    }) })) : []} /><span className="lan-label" title={settings.allowLan ? t('lanOn') : t('lanOff')}>LAN <i className={'status-dot' + (settings.allowLan ? ' active' : '')} /></span></div>
    <div className={'status-chip status-tun' + (tunEnabled ? ' is-on' : '')} title={tunReason} aria-busy={applyingTun}>
      {applyingTun ? <LoaderCircle size={14} className="spinning" aria-label={t('tunApplying')} /> : <ShieldCheck size={14} />}
      {savedTunInactive ? <Menu label="TUN" actions={[{ label: t('clearSavedTun'), run: () => toggleTun(false), disabled: Boolean(coreOperation) }]} /> : <span>TUN</span>}
      <IceSwitch label="TUN" checked={tunEnabled} onChange={toggleTun} disabled={Boolean(tunReason)} />
    </div>
    <label className={'status-chip status-select' + (runtime.systemProxyMode === 'AUTO' || runtime.systemProxyMode === 'PAC' ? ' is-on' : '')} title={t('systemProxy')}><Globe size={14} /><select aria-label={t('systemProxy')} value={runtime.systemProxyMode} onChange={event => {
      const nextMode = event.target.value as SystemProxyMode;
      const previous = runtime;
      useWorkspace.setState({ runtime: { ...previous, systemProxyMode: nextMode } });
      void attempt(async () => {
        try { useWorkspace.setState({ runtime: await desktop.setProxyMode(nextMode) }); }
        catch (error) { useWorkspace.setState({ runtime: previous }); throw error; }
      });
    }}>{Object.entries(modes).map(([mode,label]) => <option key={mode} value={mode} disabled={!runtime.running && (mode === 'AUTO' || mode === 'PAC')}>{t(label)}</option>)}</select><ChevronDown size={12} /></label>
    <label className="status-chip status-select route-select" title={t('routing')}><Route size={14} /><select aria-label={t('routing')} value={desktopSettings.activeRoutingProfileId} onChange={event => {
      const nextRoute = event.target.value;
      const previousRoute = desktopSettings.activeRoutingProfileId;
      useWorkspace.getState().setDesktop({ ...desktopSettings, activeRoutingProfileId: nextRoute });
      void attempt(async () => {
        try { useWorkspace.getState().setSnapshot(await desktop.activateRouting(nextRoute)); }
        catch (error) {
          const current = useWorkspace.getState().data;
          if (current) useWorkspace.getState().setDesktop({ ...current.desktopSettings, activeRoutingProfileId: previousRoute });
          throw error;
        }
      });
    }}>{desktopSettings.routingProfiles.map(profile => <option key={profile.id} value={profile.id}>{routeName(profile, t)}</option>)}</select><ChevronDown size={12} /></label>
    {(activeAppLocks > 0 || presentation.coverage !== 'inactive' || presentation.mode === 'standalone') && <button
      type="button"
      data-coverage={presentation.coverage}
      className={'status-chip status-applock' + (presentation.coverage === 'full' || presentation.coverage === 'standalone' ? ' is-on' : '')}
      title={t('appLockShort', { count: activeAppLocks }) + ' · ' + t(presentation.coverageKey)}
      aria-label={t('appLockTitle') + ' · ' + t(presentation.coverageKey)}
      onClick={() => useWorkspace.getState().open({ name: 'appLock' })}
    ><Lock size={13} aria-hidden="true" />{t('appLockShort', { count: activeAppLocks })}</button>}
    <div className={'status-active' + (presentation.active ? ' is-on' : '')} title={runtime.lastError ? errorMessage(runtime.lastError, t) : activeName ?? t('noActive')}><i className={'status-dot pulse' + (presentation.active ? ' active' : '')} /><span>{activeName ?? t('noActive')}</span>{settings.showPublicIp && exitIp && <button className={'exit-ip' + (presentation.mode !== 'running' ? ' is-cached' : '')} type="button" title={presentation.mode !== 'running' ? `${t('cachedValue')} · ${exitIp}` : exitIp} onClick={() => void attempt(() => copy(exitIp))}>{exitIp}</button>}</div>
    {(presentation.active || presentation.mode === 'standalone') && <button
      type="button"
      className={'status-engine' + (engine.label === 'IceCore' ? ' status-engine-native' : '') + (presentation.standaloneDegraded ? ' is-degraded' : '')}
      title={engine.detail}
      aria-label={[t('openCoreEngineSettings', { engine: engine.label }), engine.bridge?.label, engine.bridge?.version, presentation.standaloneDegraded ? t('lockInactive') : undefined].filter(Boolean).join(' · ')}
      onClick={() => useWorkspace.getState().open({ name: 'options', tab: 'resources' })}
    ><Cpu size={13} aria-hidden="true" />{engine.label}{engine.bridge && <GitMerge size={12} className="engine-bridge-icon" aria-hidden="true" />}</button>}
    {settings.showTrafficStats && <TrafficRates />}
  </footer>;
}, (prev, next) =>
  prev.data.appSettings === next.data.appSettings
  && prev.data.desktopSettings.coreEngineMode === next.data.desktopSettings.coreEngineMode
  && prev.data.desktopSettings.mixedPortEnabled === next.data.desktopSettings.mixedPortEnabled
  && prev.data.desktopSettings.tunEnabled === next.data.desktopSettings.tunEnabled
  && prev.data.desktopSettings.activeRoutingProfileId === next.data.desktopSettings.activeRoutingProfileId
  && prev.data.desktopSettings.routingProfiles === next.data.desktopSettings.routingProfiles
  && prev.data.desktopSettings.appLocksEnabled === next.data.desktopSettings.appLocksEnabled
  && prev.data.desktopSettings.appLocks === next.data.desktopSettings.appLocks
  && prev.data.store.selectedId === next.data.store.selectedId
  && prev.data.store.servers === next.data.store.servers
  && prev.data.runtimeStatus === next.data.runtimeStatus
);

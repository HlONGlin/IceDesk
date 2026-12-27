import { ArrowDown, ArrowUp, Check, Cpu, GitMerge, Layers3, Terminal } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { enginePresentation } from '../../lib/runtimePresentation';
import { desktop } from '../../lib/tauri';
import { nightModes } from '../../lib/theme';
import { chooseCore } from '../../lib/workspaceActions';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { Bootstrap, GeoVersion } from '../../types/ipc';
import { normalizeEngineMode, type AppSettings, type DesktopSettings, type NightMode } from '../../types/models';
import { Button, ThemeCards } from '../ui';
import { FormModal, NumberField, SelectField, Tabs, TextArea, TextField, ToggleField, YamlField, literals, type Choice } from './fields';
import { GeoList, UpdateProgressCard } from './AboutUpdateModal';

const tabs = ['inbound', 'appearance', 'testingSettings', 'systemProxy', 'tunSettings', 'resources'];
const autostartChoices = [['off', 'off'], ['standard', 'startOnBootStandard'], ['administrator', 'startOnBootAdmin']] as const;

const engineChoices = [
  { mode: 'RUST', title: 'engineRustTitle', description: 'engineRustDescription', tags: ['engineRecommended', 'engineInProcess'], Icon: Cpu },
  { mode: 'HYBRID', title: 'engineHybrid', description: 'engineHybridDescription', tags: ['engineNativeIngress', 'engineWarmPool'], Icon: Layers3 },
  { mode: 'MIHOMO', title: 'engineMihomoTitle', description: 'engineMihomoDescription', tags: ['engineClashCompatibility', 'engineAppLockGuard'], Icon: Terminal },
] as const;

const toolbarShortcutIds = ['reload', 'appLock', 'floatingBall', 'routing', 'dns', 'groups', 'options', 'hotkeys'] as const;
type ToolbarShortcutId = typeof toolbarShortcutIds[number];
const toolbarShortcutLabels: Record<ToolbarShortcutId, string> = {
  reload: 'shortcutReload',
  appLock: 'shortcutAppLock',
  floatingBall: 'shortcutFloatingBall',
  routing: 'shortcutRouting',
  dns: 'shortcutDns',
  groups: 'shortcutGroups',
  options: 'shortcutOptions',
  hotkeys: 'shortcutHotkeys',
};
const normalizeToolbarShortcuts = (shortcuts?: string[]): ToolbarShortcutId[] => {
  const valid = (shortcuts ?? ['reload']).filter((value): value is ToolbarShortcutId => (toolbarShortcutIds as readonly string[]).includes(value));
  return [...new Set<ToolbarShortcutId>(valid.length > 0 ? valid : ['reload'])];
};

function SettingsGroup({ title, children }: { title?: string; children: ReactNode }) {
  return <section className="option-group" aria-label={title}>
    {title && <h3>{title}</h3>}
    <div className="option-group-body">{children}</div>
  </section>;
}

export default function OptionSettingsModal({ data, initialTab, onClose }: { data: Bootstrap; initialTab?: string; onClose: () => void }) {
  const { t } = useTranslation();
  const [tab, setTab] = useState(initialTab ?? 'inbound');
  const [app, setApp] = useState<Partial<AppSettings>>({});
  const [desk, setDesk] = useState<Partial<DesktopSettings>>({});
  const [yaml, setYaml] = useState<string>();
  const [geo, setGeo] = useState<GeoVersion[]>([]);
  const [assetBusy, setAssetBusy] = useState(false);
  const a = { ...data.appSettings, ...app };
  const d = { ...data.desktopSettings, ...desk };
  const autostartMode = d.startOnBoot ? (d.startOnBootAsAdmin ? 'administrator' : 'standard') : 'off';
  const hadAdminAutostart = data.desktopSettings.startOnBoot && data.desktopSettings.startOnBootAsAdmin;
  const runtime = useWorkspace(state => state.runtime) ?? data.runtimeStatus;
  const engine = enginePresentation(t, runtime, data.desktopSettings.coreEngineMode);
  const selectedEngine = normalizeEngineMode(d.coreEngineMode);
  const updateProgress = useWorkspace(state => state.updateProgress);
  const changeApp = <K extends keyof AppSettings>(key: K, value: AppSettings[K]) => setApp(old => ({ ...old, [key]: value }));
  const changeDesk = <K extends keyof DesktopSettings>(key: K, value: DesktopSettings[K]) => setDesk(old => ({ ...old, [key]: value }));
  const localized = <T extends string>(choices: readonly Choice<T>[]): Choice<T>[] => choices.map(([value, label]) => [value, t(label)]);
  const enabledToolbarShortcuts = normalizeToolbarShortcuts(d.navShortcuts);
  const orderedToolbarShortcuts = [...enabledToolbarShortcuts, ...toolbarShortcutIds.filter(id => !enabledToolbarShortcuts.includes(id))];
  const toggleToolbarShortcut = (id: ToolbarShortcutId) => {
    if (enabledToolbarShortcuts.includes(id)) {
      if (enabledToolbarShortcuts.length > 1) changeDesk('navShortcuts', enabledToolbarShortcuts.filter(value => value !== id));
      return;
    }
    changeDesk('navShortcuts', [...enabledToolbarShortcuts, id]);
  };
  const moveToolbarShortcut = (id: ToolbarShortcutId, offset: -1 | 1) => {
    const index = enabledToolbarShortcuts.indexOf(id);
    const target = index + offset;
    if (index < 0 || target < 0 || target >= enabledToolbarShortcuts.length) return;
    const next = [...enabledToolbarShortcuts];
    const current = next[index];
    const adjacent = next[target];
    if (!current || !adjacent) return;
    next[index] = adjacent;
    next[target] = current;
    changeDesk('navShortcuts', next);
  };
  const asset = (update?: () => Promise<unknown>) => {
    setAssetBusy(true);
    void attempt(async () => { await update?.(); setGeo(await desktop.geoStatus()); }).finally(() => setAssetBusy(false));
  };
  const apply = async () => {
    const state = useWorkspace.getState();
    if (Object.keys(desk).length) {
      const next = { ...(state.data ?? data).desktopSettings, ...desk };
      if (next.coreEngineMode !== undefined) next.coreEngineMode = normalizeEngineMode(next.coreEngineMode);
      state.setSnapshot(await desktop.saveDesktop(next));
    }
    if (Object.keys(app).length) state.setSnapshot(await desktop.saveSettings({ ...(useWorkspace.getState().data ?? data).appSettings, ...app }));
  };
  return <FormModal className="option-settings" title={t('options')} onClose={onClose} onSave={apply} disabled={assetBusy}>
    <Tabs items={tabs.map(value => [value, t(value)])} value={tab} onChange={setTab} />
    <div className="option-settings-scroll" key={tab}>
      {tab === 'inbound' && <div className="option-columns">
        <div>
          <SettingsGroup title={t('listeningPorts')}>
            <ToggleField label={t('enableMixedPort')} checked={d.mixedPortEnabled} onChange={value => changeDesk('mixedPortEnabled', value)} />
            {!d.mixedPortEnabled && <ToggleField label={t('socksEnabled')} checked={a.socksEnabled} onChange={value => changeApp('socksEnabled', value)} />}
            <NumberField label={t(d.mixedPortEnabled ? 'mixedPort' : 'socksPort')} value={a.socksPort} onChange={value => changeApp('socksPort', value)} min={1} max={65535} />
            {!d.mixedPortEnabled && <><ToggleField label={t('httpEnabled')} checked={a.httpEnabled} onChange={value => changeApp('httpEnabled', value)} /><NumberField label={t('httpPort')} value={a.httpPort} onChange={value => changeApp('httpPort', value)} min={1} max={65535} /></>}
          </SettingsGroup>
          <SettingsGroup title={t('proxyAuthentication')}>
            <TextField label={t('username')} value={a.socksUsername} onChange={value => changeApp('socksUsername', value)} />
            <TextField label={t('password')} type="password" value={a.socksPassword} onChange={value => changeApp('socksPassword', value)} />
          </SettingsGroup>
          <SettingsGroup title="Hysteria">
            <TextField label={t('hysteriaDefaultUp')} value={d.hysteriaDefaultUp} placeholder="20 Mbps" onChange={value => changeDesk('hysteriaDefaultUp', value)} />
            <TextField label={t('hysteriaDefaultDown')} value={d.hysteriaDefaultDown} placeholder="100 Mbps" onChange={value => changeDesk('hysteriaDefaultDown', value)} />
          </SettingsGroup>
        </div>
        <div>
          <SettingsGroup title={t('inboundConnections')}>
            <ToggleField label={t('socksUdp')} checked={a.socksUdp} onChange={value => changeApp('socksUdp', value)} />
            <ToggleField label={t('sniffing')} checked={d.sniffingEnabled} onChange={value => changeDesk('sniffingEnabled', value)} />
            <ToggleField label={t('allowLan')} checked={a.allowLan} onChange={value => changeApp('allowLan', value)} />
          </SettingsGroup>
          <SettingsGroup title={t('coreDefaults')}>
            <SelectField label={t('level')} value={d.logLevel} options={localized(literals(['debug', 'info', 'warning', 'error', 'silent'] as const))} onChange={value => changeDesk('logLevel', value)} />
            <SelectField label={t('findProcess')} value={d.findProcessMode} options={literals(['strict', 'always', 'off'])} onChange={value => changeDesk('findProcessMode', value)} />
            <TextField label={t('defaultFingerprint')} value={d.defaultFingerprint} placeholder="chrome" onChange={value => changeDesk('defaultFingerprint', value)} />
          </SettingsGroup>
        </div>
      </div>}
      {tab === 'appearance' && <>
        <SettingsGroup>
          <div><ThemeCards value={a.theme} onChange={value => changeApp('theme', value)} /></div>
          <SelectField label={t('nightMode')} value={a.nightMode} options={localized(Object.entries(nightModes) as Choice<NightMode>[])} onChange={value => changeApp('nightMode', value)} />
          <SelectField label={t('textSize')} value={a.textSize} options={localized([['SMALL', 'small'], ['MEDIUM', 'medium'], ['LARGE', 'large']])} onChange={value => changeApp('textSize', value)} />
          <SelectField label={t('language')} value={a.language} options={[['zh-CN', '简体中文'], ['zh-TW', '繁體中文'], ['en', 'English']]} onChange={value => changeApp('language', value)} />
          <SelectField label={t('layout')} value={d.layoutMode} options={localized([['HORIZONTAL', 'horizontal'], ['VERTICAL', 'vertical'], ['LIST_ONLY', 'listOnly']])} onChange={value => changeDesk('layoutMode', value)} />
        </SettingsGroup>
        <SettingsGroup title={t('toolbarShortcuts')}>
          <p className="toolbar-shortcuts-hint muted">{t('toolbarShortcutsHint')}</p>
          <div className="toolbar-shortcuts-list">
            {orderedToolbarShortcuts.map(id => {
              const enabled = enabledToolbarShortcuts.includes(id);
              const position = enabledToolbarShortcuts.indexOf(id);
              const label = t(toolbarShortcutLabels[id]);
              return <div className="toolbar-shortcut-row" data-enabled={enabled} key={id}>
                <label className="toolbar-shortcut-label"><input type="checkbox" checked={enabled} onChange={() => toggleToolbarShortcut(id)} /><span>{label}</span></label>
                <div className="toolbar-shortcut-actions">
                  <Button variant="ghost" className="icon-button" aria-label={`${t('moveUp')} ${label}`} title={t('moveUp')} disabled={!enabled || position === 0} onClick={() => moveToolbarShortcut(id, -1)}><ArrowUp size={14} /></Button>
                  <Button variant="ghost" className="icon-button" aria-label={`${t('moveDown')} ${label}`} title={t('moveDown')} disabled={!enabled || position === enabledToolbarShortcuts.length - 1} onClick={() => moveToolbarShortcut(id, 1)}><ArrowDown size={14} /></Button>
                </div>
              </div>;
            })}
          </div>
        </SettingsGroup>
        <SettingsGroup title={t('windowBehavior')}>
          <SelectField label={t('closeBehavior')} value={d.closeToTray ? 'closeToTray' : d.minimizeOnClose ? 'minimizeOnClose' : 'quitOnClose'} options={localized([['closeToTray', 'closeToTray'], ['minimizeOnClose', 'minimizeOnClose'], ['quitOnClose', 'quitOnClose']])} onChange={value => setDesk(old => ({ ...old, closeToTray: value === 'closeToTray', minimizeOnClose: value === 'minimizeOnClose' }))} />
          {data.platform === 'windows' && <>
            <SelectField label={t('startOnBoot')} value={autostartMode} options={localized(autostartChoices)} onChange={mode => setDesk(old => ({
              ...old,
              startOnBoot: mode !== 'off',
              startOnBootAsAdmin: mode === 'administrator' || (mode === 'off' && data.desktopSettings.startOnBootAsAdmin),
            }))} />
            {(autostartMode === 'administrator' || hadAdminAutostart) && <div className="muted">{t('startOnBootAdminHint')}</div>}
          </>}
          {(['alwaysOnTop', 'autoHideOnStart', 'autoCheckUpdate', 'checkUpdateViaProxy', 'allowInsecureSubscriptions'] as const).map(key => <ToggleField key={key} label={t(key)} checked={d[key]} onChange={value => changeDesk(key, value)} />)}
          {(['showPublicIp', 'showTrafficStats', 'showNodeLatency'] as const).map(key => <ToggleField key={key} label={t(key)} checked={a[key]} onChange={value => changeApp(key, value)} />)}
        </SettingsGroup>
      </>}
      {tab === 'testingSettings' && <SettingsGroup>
        <NumberField label={t('speedTestConcurrency')} value={d.speedTestConcurrency} min={1} max={32} onChange={value => changeDesk('speedTestConcurrency', value)} />
        <NumberField label={t('speedTestTimeoutMs')} value={d.speedTestTimeoutMs} min={200} max={30000} onChange={value => changeDesk('speedTestTimeoutMs', value)} />
        <TextField label={t('testUrl')} value={a.testUrl} onChange={value => changeApp('testUrl', value)} wide />
        <TextField label={t('speedDownloadUrl')} value={d.speedDownloadUrl} onChange={value => changeDesk('speedDownloadUrl', value)} wide />
        <TextField label={t('udpTestTarget')} value={d.udpTestTarget} onChange={value => changeDesk('udpTestTarget', value)} placeholder="dns:1.1.1.1, ntp, stun, mcbe" wide />
        <TextField label={t('ipLookupUrl')} value={d.ipLookupUrl} onChange={value => changeDesk('ipLookupUrl', value)} wide />
      </SettingsGroup>}
      {tab === 'systemProxy' && <SettingsGroup>
        <ToggleField label={t('systemProxyNotLocal')} checked={d.systemProxyNotLocal} onChange={value => changeDesk('systemProxyNotLocal', value)} />
        <NumberField label={t('pacPort')} value={d.pacPort} min={1024} max={65535} onChange={value => changeDesk('pacPort', value)} />
        <TextField label={t('systemProxyExceptions')} value={d.systemProxyExceptions} onChange={value => changeDesk('systemProxyExceptions', value)} wide />
        <TextArea label={t('pacRules')} value={d.pacRules} onChange={value => changeDesk('pacRules', value)} />
      </SettingsGroup>}
      {tab === 'tunSettings' && <SettingsGroup>
        <SelectField label={t('tunStack')} value={d.tunStack} options={literals(['system', 'gvisor', 'mixed'])} onChange={value => changeDesk('tunStack', value)} />
        <NumberField label="MTU" value={a.tunMtu} min={1280} max={1500} onChange={value => changeApp('tunMtu', value)} />
        <ToggleField label={t('tunAutoRoute')} checked={d.tunAutoRoute} onChange={value => changeDesk('tunAutoRoute', value)} />
        <ToggleField label={t('tunStrictRoute')} checked={d.tunStrictRoute} onChange={value => changeDesk('tunStrictRoute', value)} />
        <ToggleField label="IPv6" checked={a.ipv6Enabled} onChange={value => changeApp('ipv6Enabled', value)} />
        <TextArea label={t('tunDnsHijack')} value={d.tunDnsHijack.join('\n')} onChange={value => changeDesk('tunDnsHijack', value.split('\n'))} rows={3} />
        <div className="option-status"><span>{t('wintunStatus')}</span><span>{t(data.wintunReady ? 'ready' : 'unsupported')}</span></div>
        <div className="option-status"><span>{t('adminStatus')}</span><span>{t(data.isAdmin ? 'on' : 'off')}</span></div>
        <div className="full inline-actions"><Button disabled={data.isAdmin || data.platform !== 'windows'} onClick={() => void attempt(() => desktop.restartElevated())}>{t('restartAdmin')}</Button></div>
      </SettingsGroup>}
      {tab === 'resources' && <SettingsGroup>
        <fieldset className="engine-picker">
          <legend>{t('coreEngineMode')}</legend>
          <div className="engine-grid">
            {engineChoices.map(({ mode, title, description, tags, Icon }) => (
              <label className="engine-card" key={mode}>
                <input className="sr-only" type="radio" name="core-engine" value={mode} checked={selectedEngine === mode}
                  aria-label={t(title)} aria-describedby={'engine-desc-' + mode}
                  onChange={() => changeDesk('coreEngineMode', mode)} />
                <span className="engine-card-heading"><Icon size={17} /><strong>{t(title)}</strong>{selectedEngine === mode && <Check size={15} className="engine-check" aria-hidden="true" />}</span>
                <span className="engine-card-description" id={'engine-desc-' + mode}>{t(description)}</span>
                <span className="engine-capabilities">{tags.map(tag => <span key={tag}>{t(tag)}</span>)}</span>
              </label>
            ))}
          </div>
        </fieldset>
        <div className="engine-architecture" role="status">
          <div className="engine-architecture-main"><Cpu size={16} aria-hidden="true" /><span>{t('engineArchitecture')}</span><strong>{engine.label}</strong>
            {engine.version && <span className="engine-version">{engine.version}</span>}
            <span className="engine-run-state">{t(runtime?.appLockStandalone && runtime.appLockInterceptActive !== false ? 'standaloneRunning' : runtime?.running ? 'running' : 'stopped')}</span>
          </div>
          {engine.bridge && <div className="engine-architecture-bridge">
            <span className="engine-bridge-badge"><GitMerge size={13} aria-hidden="true" />{engine.bridge.label}</span>
            {engine.bridge.version && <span className="engine-version">{engine.bridge.version}</span>}
            {engine.bridge.reason && <span>{engine.bridge.reason}</span>}
          </div>}
          {selectedEngine === 'MIHOMO' && (runtime?.mihomoCoreReady === false || (runtime?.mihomoCoreReady === undefined && !runtime?.coreReady)) && <p className="engine-install-hint">
            {t('engineMihomoInstallHint')}
          </p>}
          {selectedEngine === 'HYBRID' && runtime?.mihomoCoreReady === false && <p className="engine-install-hint">
            {t('engineHybridBridgeHint')}
          </p>}
        </div>
        {d.corePath && <p className="engine-path muted">{d.corePath}</p>}
        <div className="inline-actions full"><Button onClick={() => asset(chooseCore)} disabled={assetBusy}>{t('chooseCore')}</Button><Button onClick={() => asset(async () => useWorkspace.getState().setSnapshot(await desktop.installCore()))} disabled={assetBusy}>{t('downloadCore')}</Button><Button disabled={assetBusy} onClick={() => asset(() => desktop.updateGeo())}>{t('updateGeo')}</Button><Button disabled={assetBusy} onClick={() => asset()}>{t('geoStatus')}</Button></div>
        {updateProgress && updateProgress.target !== 'check' && <div className="full"><UpdateProgressCard progress={updateProgress} /></div>}
        {geo.length > 0 && <GeoList versions={geo} />}
        <NumberField label={t('geoUpdateIntervalHours')} value={d.geoUpdateIntervalHours} onChange={value => changeDesk('geoUpdateIntervalHours', value)} min={0} max={720} />
        <p className="muted full">{t('geoUpdateHint')}</p>
        <TextField label={t('geoSourceMirror')} value={d.geoSourceMirror} onChange={value => changeDesk('geoSourceMirror', value)} wide />
        <NumberField label={t('logRetentionDays')} value={a.logRetentionDays} min={1} max={365} onChange={value => changeApp('logRetentionDays', value)} />
        <div className="full inline-actions"><Button disabled={!data.store.selectedId} onClick={() => void attempt(async () => { if (data.store.selectedId) setYaml(await desktop.exportYaml(data.store.selectedId)); })}>{t('generatedYaml')}</Button></div>
        {yaml !== undefined && <TextArea label={t('generatedYaml')} value={yaml} readOnly />}
        <ToggleField label={t('template')} checked={d.configOverrideYamlEnabled} onChange={value => changeDesk('configOverrideYamlEnabled', value)} />
        {d.configOverrideYamlEnabled && <YamlField label="YAML" value={d.configOverrideYaml} onChange={value => changeDesk('configOverrideYaml', value)} />}
      </SettingsGroup>}
    </div>
  </FormModal>;
}

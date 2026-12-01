import { Bell, ChevronDown, CircleHelp, ClipboardPaste, ExternalLink, LayoutGrid, Moon, Power, RefreshCcw, Settings2, Sun, Terminal, Upload } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { save } from '@tauri-apps/plugin-dialog';
import { openUrl } from '@tauri-apps/plugin-opener';
import { desktop } from '../../lib/tauri';
import { changeAppearance, changeCore, changeStore, changeWorkspace, chooseCore, clipboardImport, fileImport, screenImport } from '../../lib/workspaceActions';
import { nightModes, themeNames } from '../../lib/theme';
import { protocolLabels, protocols } from '../../lib/profiles';
import { attempt, useWorkspace, type ModalName } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import type { LayoutMode, NightMode } from '../../types/models';
import { Button, Menu, ThemeCards, ThemeSwatch, type MenuAction } from '../ui';

const layoutNames: Record<LayoutMode, string> = { HORIZONTAL: 'horizontal', VERTICAL: 'vertical', LIST_ONLY: 'listOnly' };
const divider = { label: '', divider: true };

export default function TopMenuBar({ data }: { data: Bootstrap }) {
  const { t } = useTranslation();
  const group = useWorkspace(state => state.group);
  const release = useWorkspace(state => state.release);
  const coreOperation = useWorkspace(state => state.coreOperation);
  const runtime = useWorkspace(state => state.runtime) ?? data.runtimeStatus;
  const set = useWorkspace.getState();
  const open = (name: ModalName, tab?: string) => () => set.open({ name, tab });
  const run = (operation: () => Promise<unknown>) => () => { void attempt(operation); };
  const server: MenuAction[] = [
    { label: t('paste'), run: run(clipboardImport), icon: <ClipboardPaste size={14} />, shortcut: 'Ctrl+V' },
    { label: t('manualImport'), run: open('paste') },
    { label: t('scanScreen'), run: run(screenImport), shortcut: 'Ctrl+S' },
    { label: t('scanImage'), run: run(() => fileImport('image')) }, { label: t('fileImport'), run: run(() => fileImport('file')) }, divider,
    { label: t('addNode'), children: protocols.map(protocol => ({ label: protocolLabels[protocol], run: () => set.open({ name: 'node', protocol }) })) },
    ...(['custom', 'chain', 'balance'] as const).map(mode => ({ label: t(mode), run: () => set.open({ name: 'node', mode }) })),
  ];
  const groupActions = [
    { label: t('manageGroups'), run: open('groups') }, divider,
    ...(['updateAll', 'updateAllProxy', 'updateCurrent', 'updateCurrentProxy'] as const).map((label, index) => ({ label: t(label), disabled: index >= 2 && !data.store.subscriptions.some(sub => sub.id === group), run: () => { void changeStore(() => desktop.updateSubscriptions(index >= 2 ? group : 'all', index % 2 === 1)); } })),
  ];
  const settings: MenuAction[] = [
    { label: t('options'), run: open('options'), shortcut: 'Ctrl+,' }, { label: t('routing'), run: open('routing') },
    { label: t('dns'), run: open('dns') }, { label: t('template'), run: open('options', 'resources') }, { label: t('hotkeys'), run: open('hotkeys') }, divider,
    { label: t('restartAdmin'), disabled: data.platform !== 'windows' || data.isAdmin, run: run(() => desktop.restartElevated()) },
    { label: t('uwp'), disabled: data.platform !== 'windows', run: open('uwp') },
    { label: t('clearTraffic'), run: () => set.open({ name: 'confirm', text: t('clearTraffic') + '?', confirm: () => desktop.clearTraffic().then(set.setStore) }) }, divider,
    { label: t('regions'), children: ([['cn','china'],['ru','russia'],['ir','iran']] as const).map(([id, name]) => ({ label: t(name), run: run(async () => set.setSnapshot(await desktop.applyPreset(id))) })) },
    { label: t('backup'), run: open('backup') }, { label: t('openConfig'), run: run(desktop.openConfig) },
  ];
  const help = [
    { label: t('checkUpdates'), run: open('about'), icon: <Bell size={14} /> },
    { label: t('diagnostics'), run: run(async () => { const path = await save({ defaultPath: 'icedesk-diagnostics.json' }); if (path) await desktop.diagnostics(path); }) },
    { label: t('homepage'), icon: <ExternalLink size={14} />, run: run(() => openUrl('https://github.com/HlONGlin/IceDesk')) },
    { label: t('about'), run: open('about'), icon: <CircleHelp size={14} /> },
  ];
  const cycleLayout = () => {
    const choices = Object.keys(layoutNames) as LayoutMode[];
    const layoutMode = choices[(choices.indexOf(data.desktopSettings.layoutMode) + 1) % choices.length];
    if (layoutMode) void attempt(() => changeWorkspace({ layoutMode }));
  };
  return <>
    <header className="app-header">
      <nav className="main-nav" aria-label={t('workspace')}>
        <Menu label={t('servers')} actions={server} />
        <Menu label={t('subscriptions')} actions={groupActions} />
        <Menu label={t('settings')} actions={settings} />
        <Button variant="ghost" onClick={() => void changeCore('reload', desktop.reload)} disabled={Boolean(coreOperation) || !data.store.selectedId || !runtime.coreReady} title="F5"><RefreshCcw size={14} />{t('reload')}</Button>
        <Menu label={t('help')} actions={help} />
      </nav>
      <div className="header-tools">
        {release && <Button className="update-badge" variant="ghost" onClick={open('about')}><Bell size={14} />{t('available', { version: release.version })}</Button>}
        <Button className="layout-button" variant="ghost" title={t('layout')} aria-label={t('layout')} onClick={cycleLayout}><LayoutGrid size={15} /><span>{t(layoutNames[data.desktopSettings.layoutMode])}</span></Button>
        <details className="theme-picker"><summary aria-label={t('theme')} className="button ghost"><ThemeSwatch theme={data.appSettings.theme} /><span>{t(themeNames[data.appSettings.theme])}</span><ChevronDown size={12} /></summary>
          <div className="theme-flyout"><ThemeCards value={data.appSettings.theme} onChange={theme => void attempt(() => changeAppearance({ theme }))} /></div>
        </details>
        <Menu label={t('nightMode')} className="mode-menu" icon={data.appSettings.nightMode === 'DISABLED' ? <Sun size={15} /> : <Moon size={15} />} actions={Object.entries(nightModes).map(([mode, label]) => ({ label: (mode === data.appSettings.nightMode ? '✓ ' : '') + t(label), run: run(() => changeAppearance({ nightMode: mode as NightMode })) }))} align="end" />
        <Button className="exit-button" variant="ghost" title={t('exit')} aria-label={t('exit')} onClick={run(desktop.exit)}><Power size={15} /></Button>
      </div>
    </header>
    {!runtime.coreReady && <div className="core-banner" role="status"><Terminal size={18} /><strong>{t('mihomoMissing')}</strong><div><Button onClick={run(async () => set.setSnapshot(await desktop.installCore()))}><Upload size={14} />{t('downloadCore')}</Button><Button variant="ghost" onClick={run(chooseCore)}>{t('chooseCore')}</Button></div></div>}
  </>;
}


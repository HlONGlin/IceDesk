import { enginePresentation, runtimePresentation } from '../../lib/runtimePresentation';
import * as Dropdown from '@radix-ui/react-dropdown-menu';
import { invoke } from '@tauri-apps/api/core';
import { Bell, Check, ChevronDown, CircleHelp, ClipboardPaste, Columns2, ExternalLink, GitMerge, Keyboard, Layers3, Lock, Moon, Network, Palette, PictureInPicture2, Power, RefreshCcw, Rows2, Route, Settings2, Sun, TableProperties, Terminal, Upload, type LucideIcon } from 'lucide-react';
import { memo, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { save } from '@tauri-apps/plugin-dialog';
import { openUrl } from '@tauri-apps/plugin-opener';
import { desktop } from '../../lib/tauri';
import { changeAppearance, changeCore, changeStore, changeWorkspace, chooseCore, clipboardImport, fileImport, screenImport } from '../../lib/workspaceActions';
import { nightModes } from '../../lib/theme';
import { protocolLabels, protocols } from '../../lib/profiles';
import { attempt, useWorkspace, type ModalName } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import type { LayoutMode, NightMode } from '../../types/models';
import { Button, Menu, ThemeCards, ThemeSwatch, type MenuAction } from '../ui';
import WindowControls, { customTitleBar } from './WindowControls';

const layoutNames: Record<LayoutMode, string> = { HORIZONTAL: 'horizontal', VERTICAL: 'vertical', LIST_ONLY: 'listOnly' };
const layoutIcons: Record<LayoutMode, LucideIcon> = { HORIZONTAL: Columns2, VERTICAL: Rows2, LIST_ONLY: TableProperties };
const divider = { label: '', divider: true };
const navShortcutIds = ['reload', 'appLock', 'floatingBall', 'routing', 'dns', 'groups', 'options', 'hotkeys'] as const;
type NavShortcutId = typeof navShortcutIds[number];
const isNavShortcutId = (value: string): value is NavShortcutId => (navShortcutIds as readonly string[]).includes(value);

export default memo(function TopMenuBar({ data }: { data: Bootstrap }) {
  const { t } = useTranslation();
  const group = useWorkspace(state => state.group);
  const release = useWorkspace(state => state.release);
  const coreOperation = useWorkspace(state => state.coreOperation);
  const runtime = useWorkspace(state => state.runtime) ?? data.runtimeStatus;
  const presentation = runtimePresentation(runtime);
  const engine = enginePresentation(t, runtime, data.desktopSettings.coreEngineMode);
  const runtimeDetail = [engine.detail, t(presentation.modeKey), presentation.mode === 'running' && runtime.activeServerName].filter(Boolean).join(' · ');
  const missingExternalCore = engine.mode === 'MIHOMO' && (runtime.mihomoCoreReady === false || (runtime.mihomoCoreReady === undefined && !runtime.coreReady));
  const set = useWorkspace.getState();
  const open = (name: ModalName, tab?: string) => () => set.open({ name, tab });
  const run = (operation: () => Promise<unknown>) => () => { void attempt(operation); };
  const server = (): MenuAction[] => [
    { label: t('paste'), run: run(clipboardImport), icon: <ClipboardPaste size={14} />, shortcut: 'Ctrl+V' },
    { label: t('manualImport'), run: open('paste') },
    { label: t('scanScreen'), run: run(screenImport), shortcut: 'Ctrl+S' },
    { label: t('scanImage'), run: run(() => fileImport('image')) }, { label: t('fileImport'), run: run(() => fileImport('file')) }, divider,
    { label: t('addNode'), children: protocols.map(protocol => ({ label: protocolLabels[protocol], run: () => set.open({ name: 'node', protocol }) })) },
    ...(['custom', 'chain', 'balance'] as const).map(mode => ({ label: t(mode), run: () => set.open({ name: 'node', mode }) })),
  ];
  const groupActions = () => [
    { label: t('manageGroups'), run: open('groups') }, divider,
    ...(['updateAll', 'updateAllProxy', 'updateCurrent', 'updateCurrentProxy'] as const).map((label, index) => ({ label: t(label), disabled: index >= 2 && !data.store.subscriptions.some(sub => sub.id === group), run: () => { void changeStore(() => desktop.updateSubscriptions(index >= 2 ? group : 'all', index % 2 === 1)); } })),
  ];
  const activeAppLockCount = (data.desktopSettings.appLocksEnabled ?? true)
    ? (data.desktopSettings.appLocks ?? []).filter(rule => rule.enabled).length
    : 0;
  const settings = (): MenuAction[] => [
    { label: t('options'), run: open('options'), shortcut: 'Ctrl+,' }, { label: t('routing'), run: open('routing') },
    { label: t('floatingBall'), run: run(() => invoke('floating_ball_toggle_visible')) },
    { label: t('appLockTitle'), run: open('appLock') },
    { label: t('dns'), run: open('dns') }, { label: t('template'), run: open('options', 'resources') }, { label: t('hotkeys'), run: open('hotkeys') }, divider,
    { label: t('restartAdmin'), disabled: data.platform !== 'windows' || data.isAdmin, run: run(() => desktop.restartElevated()) },
    { label: t('uwp'), disabled: data.platform !== 'windows', run: open('uwp') },
    { label: t('clearTraffic'), run: () => set.open({ name: 'confirm', text: t('clearTraffic') + '?', confirm: () => desktop.clearTraffic().then(set.setStore) }) }, divider,
    { label: t('regions'), children: ([['cn','china'],['ru','russia'],['ir','iran']] as const).map(([id, name]) => ({ label: t(name), run: run(async () => set.setSnapshot(await desktop.applyPreset(id))) })) },
    { label: t('backup'), run: open('backup') }, { label: t('openConfig'), run: run(desktop.openConfig) },
  ];
  const navShortcuts = (data.desktopSettings.navShortcuts ?? ['reload']).filter(isNavShortcutId);
  const shortcutButtons: Record<NavShortcutId, ReactNode> = {
    reload: <Button variant="ghost" className="reload-button" onClick={() => void changeCore('reload', desktop.reload)} disabled={Boolean(coreOperation) || !data.store.selectedId || missingExternalCore} title={t('reload') + ' (F5)'}><RefreshCcw size={14} className={coreOperation === 'reload' ? 'spinning' : undefined} />{t('reload')}</Button>,
    appLock: <Button variant="ghost" className="applock-nav-button" data-coverage={presentation.coverage} onClick={open('appLock')} title={t('appLockTitle') + ' · ' + t(presentation.coverageKey)}><Lock size={14} />{t('appLockTitle')}{activeAppLockCount > 0 && <span className="nav-badge">{activeAppLockCount}</span>}</Button>,
    floatingBall: <Button variant="ghost" onClick={run(() => invoke('floating_ball_toggle_visible'))} title={t('floatingBall')}><PictureInPicture2 size={14} />{t('floatingBall')}</Button>,
    routing: <Button variant="ghost" onClick={open('routing')} title={t('routing')}><Route size={14} />{t('routing')}</Button>,
    dns: <Button variant="ghost" onClick={open('dns')} title={t('dns')}><Network size={14} />{t('dns')}</Button>,
    groups: <Button variant="ghost" onClick={open('groups')} title={t('manageGroups')}><Layers3 size={14} />{t('manageGroups')}</Button>,
    options: <Button variant="ghost" onClick={open('options')} title={t('options')}><Settings2 size={14} />{t('options')}</Button>,
    hotkeys: <Button variant="ghost" onClick={open('hotkeys')} title={t('hotkeys')}><Keyboard size={14} />{t('hotkeys')}</Button>,
  };
  const help = () => [
    { label: t('checkUpdates'), run: open('about'), icon: <Bell size={14} /> },
    { label: t('diagnostics'), run: run(async () => { const path = await save({ defaultPath: 'icedesk-diagnostics.json' }); if (path) await desktop.diagnostics(path); }) },
    { label: t('homepage'), icon: <ExternalLink size={14} />, run: run(() => openUrl('https://github.com/HlONGlin/IceDesk')) },
    { label: t('about'), run: open('about'), icon: <CircleHelp size={14} /> },
  ];
  return <>
    <header className={'app-header' + (customTitleBar ? ' has-caption' : '')} data-tauri-drag-region>
      <div className="brand" data-tauri-drag-region><img src="/icedesk.svg" alt="" draggable={false} /><span data-tauri-drag-region>IceDesk</span></div>
      <nav className="main-nav" aria-label={t('workspace')}>
        <Menu label={t('servers')} actions={server} />
        <Menu label={t('subscriptions')} actions={groupActions} />
        <Menu label={t('settings')} actions={settings} />
        <Menu label={t('help')} actions={help} />
        <span className="nav-rule" aria-hidden="true" />
        {navShortcuts.map(id => <span key={id} className="nav-shortcut">{shortcutButtons[id]}</span>)}
      </nav>
      <div className="header-drag" data-tauri-drag-region />
      <div className="header-tools">
        {release && <Button className="update-badge" variant="ghost" onClick={open('about')}><Bell size={14} />{t('available', { version: release.version })}</Button>}
        <span className={'core-pill' + (presentation.active ? ' is-on' : presentation.standaloneDegraded ? ' is-degraded' : '')} tabIndex={0} aria-label={runtimeDetail} title={runtimeDetail}>
          <i aria-hidden="true" />{engine.label}<span className="core-pill-state">{t(presentation.modeKey)}</span>
          {engine.bridge && <GitMerge className="engine-bridge-icon" size={12} role="img" aria-label={engine.bridge.label} />}
        </span>
        <div className="layout-switch" role="group" aria-label={t('layout')}>
          {(Object.keys(layoutNames) as LayoutMode[]).map(mode => {
            const Icon = layoutIcons[mode];
            return <button key={mode} type="button" aria-pressed={data.desktopSettings.layoutMode === mode} title={t(layoutNames[mode])} aria-label={t(layoutNames[mode])} onClick={() => { if (data.desktopSettings.layoutMode !== mode) void attempt(() => changeWorkspace({ layoutMode: mode })); }}><Icon size={15} /></button>;
          })}
        </div>
        <Dropdown.Root>
          <Dropdown.Trigger asChild><Button variant="ghost" className="theme-trigger" title={t('theme')} aria-label={t('theme')}><ThemeSwatch theme={data.appSettings.theme} /><ChevronDown size={12} /></Button></Dropdown.Trigger>
          <Dropdown.Portal><Dropdown.Content className="ice-menu theme-flyout" align="end" sideOffset={8}>
            <div className="flyout-title"><Palette size={14} />{t('theme')}</div>
            <ThemeCards value={data.appSettings.theme} onChange={theme => void attempt(() => changeAppearance({ theme }))} />
          </Dropdown.Content></Dropdown.Portal>
        </Dropdown.Root>
        <Menu label={t('nightMode')} className="mode-menu compact-menu" arrow={false} icon={data.appSettings.nightMode === 'DISABLED' ? <Sun size={15} /> : <Moon size={15} />} actions={() => Object.entries(nightModes).map(([mode, label]) => ({ label: t(label), icon: mode === data.appSettings.nightMode ? <Check size={14} /> : <span className="menu-check-spacer" aria-hidden="true" />, run: run(() => changeAppearance({ nightMode: mode as NightMode })) }))} align="end" />
        <Button className="exit-button" variant="ghost" title={t('exit')} aria-label={t('exit')} onClick={run(desktop.exit)}><Power size={15} /></Button>
      </div>
      <WindowControls />
    </header>
    {missingExternalCore && <div className="core-banner" role="status"><span className="banner-icon"><Terminal size={16} /></span><strong>{t('mihomoMissing')}</strong><div><Button variant="primary" onClick={run(async () => set.setSnapshot(await desktop.installCore()))}><Upload size={14} />{t('downloadCore')}</Button><Button variant="ghost" onClick={run(chooseCore)}>{t('chooseCore')}</Button></div></div>}
  </>;
}, (prev, next) =>
  prev.data.appSettings.theme === next.data.appSettings.theme
  && prev.data.appSettings.nightMode === next.data.appSettings.nightMode
  && prev.data.desktopSettings.layoutMode === next.data.desktopSettings.layoutMode
  && prev.data.desktopSettings.coreEngineMode === next.data.desktopSettings.coreEngineMode
  && prev.data.desktopSettings.appLocksEnabled === next.data.desktopSettings.appLocksEnabled
  && prev.data.desktopSettings.appLocks === next.data.desktopSettings.appLocks
  && prev.data.desktopSettings.floatingBallEnabled === next.data.desktopSettings.floatingBallEnabled
  && prev.data.desktopSettings.navShortcuts === next.data.desktopSettings.navShortcuts
  && prev.data.store.selectedId === next.data.store.selectedId
  && prev.data.store.subscriptions === next.data.store.subscriptions
  && prev.data.runtimeStatus === next.data.runtimeStatus
  && prev.data.isAdmin === next.data.isAdmin
  && prev.data.platform === next.data.platform
);


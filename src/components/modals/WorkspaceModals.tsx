import { lazy, Suspense, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { useWorkspace } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import { GroupPicker } from './GroupPicker';
import { FormModal, TextArea } from './fields';

const AboutUpdateModal = lazy(() => import('./AboutUpdateModal'));
const AppLockModal = lazy(() => import('./AppLockModal'));
const BackupRestoreModal = lazy(() => import('./BackupRestoreModal'));
const DnsSettingsModal = lazy(() => import('./DnsSettingsModal'));
const HotkeyModal = lazy(() => import('./HotkeyModal'));
const ImportConfirmModal = lazy(() => import('./ImportConfirmModal'));
const NodeEditorModal = lazy(() => import('./NodeEditorModal'));
const OptionSettingsModal = lazy(() => import('./OptionSettingsModal'));
const RoutingSettingsModal = lazy(() => import('./RoutingSettingsModal'));
const ShareQrModal = lazy(() => import('./ShareQrModal'));
const SubscriptionSettingsModal = lazy(() => import('./SubscriptionSettingsModal'));
const UwpLoopbackModal = lazy(() => import('./UwpLoopbackModal'));

function Paste({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation();
  const [value, setValue] = useState('');
  return <FormModal title={t('manualImport')} onClose={onClose} onSave={async () => { useWorkspace.getState().addImport(await desktop.parseImport('text', value)); }} saveLabel="preview" disabled={!value.trim()}><TextArea label={t('importText')} value={value} onChange={setValue} rows={8} /></FormModal>;
}

function Move({ data, ids, onClose }: { data: Bootstrap; ids: string[]; onClose: () => void }) {
  const { t } = useTranslation();
  const [group, setGroup] = useState('');
  return <FormModal title={t('move')} onClose={onClose} disabled={!group} onSave={async () => { useWorkspace.getState().setStore(await desktop.moveServers(ids, group === '@local' ? undefined : group)); }} wide={false}><GroupPicker store={data.store} value={group} onChange={setGroup} required /></FormModal>;
}

export default function WorkspaceModals({ data }: { data: Bootstrap }) {
  const { t } = useTranslation();
  const route = useWorkspace(state => state.modal);
  const preview = useWorkspace(state => state.imports[0]);
  const close = () => useWorkspace.getState().open();
  const render = () => {
    switch (route?.name) {
      case 'options': return <OptionSettingsModal data={data} initialTab={route.tab} onClose={close} />;
      case 'routing': return <RoutingSettingsModal data={data} onClose={close} />;
      case 'appLock': return <AppLockModal data={data} onClose={close} />;
      case 'dns': return <DnsSettingsModal data={data} onClose={close} />;
      case 'groups': return <SubscriptionSettingsModal data={data} id={route.id} onClose={close} />;
      case 'node': return <NodeEditorModal data={data} route={route} onClose={close} />;
      case 'share': return <ShareQrModal ids={route.ids ?? []} onClose={close} />;
      case 'backup': return <BackupRestoreModal onClose={close} />;
      case 'hotkeys': return <HotkeyModal settings={data.desktopSettings} onClose={close} />;
      case 'uwp': return <UwpLoopbackModal isAdmin={data.isAdmin} onClose={close} />;
      case 'about': return <AboutUpdateModal data={data} onClose={close} />;
      case 'paste': return <Paste onClose={close} />;
      case 'move': return <Move data={data} ids={route.ids ?? []} onClose={close} />;
      case 'confirm': return <FormModal title={t('confirm')} onClose={close} wide={false} saveLabel="confirm" focusSaveOnOpen={route.focusConfirm} onSave={async () => { await route.confirm?.(); }}><p>{route.text}</p></FormModal>;
      default: return preview ? <ImportConfirmModal key={preview.token} preview={preview} store={data.store} /> : null;
    }
  };
  return <Suspense fallback={null}>{render()}</Suspense>;
}

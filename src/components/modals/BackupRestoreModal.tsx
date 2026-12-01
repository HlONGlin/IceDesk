import { useState } from 'react';
import { open, save } from '@tauri-apps/plugin-dialog';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { V2raynPreview } from '../../types/ipc';
import { Button } from '../ui';
import { FormModal } from './fields';

const formats = [{ name: 'IceFlow Backup v1', extension: 'json' }, { name: 'IceDesk Desktop Snapshot', extension: 'zip' }] as const;

export default function BackupRestoreModal({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation();
  const [file, setFile] = useState<string>();
  const [v2rayn, setV2rayn] = useState<{ file: string; preview: V2raynPreview }>();
  if (v2rayn) {
    const { file, preview } = v2rayn;
    return <FormModal title={t('v2raynBackup')} description={t('v2raynBackupHint')} onClose={() => setV2rayn(undefined)} wide={false}
      saveLabel="confirm" disabled={preview.nodes + preview.subscriptions + preview.localGroups === 0} onSave={async () => {
        const state = useWorkspace.getState();
        state.setStore(await desktop.commitImport({ token: preview.token, importRaw: false }));
        state.toast({ level: 'success', title: 'saved' });
        onClose();
      }}>
      <p className="selection-file">{file.split(/[\\/]/).at(-1)}</p>
      <div className="import-stats">
        {([[preview.nodes, 'nodes'], [preview.subscriptions, 'subscriptions'], [preview.localGroups, 'v2raynLocalGroups']] as const).map(([count, key]) => <div key={key}><strong>{count}</strong><span>{t(key)}</span></div>)}
      </div>
      <p className="muted">{t('v2raynSkipped', { duplicates: preview.duplicates, skipped: preview.skipped })}</p>
    </FormModal>;
  }
  if (file) return <FormModal title={t('restore')} description={t('confirmRestore')} onClose={() => setFile(undefined)} onSave={async () => {
    const state = useWorkspace.getState();
    state.setSnapshot(await (file.toLowerCase().endsWith('.zip') ? desktop.importSnapshot(file) : desktop.importBackup(file)));
    state.toast({ level: 'success', title: 'saved' });
    onClose();
  }} saveLabel="restore" wide={false}><p className="selection-file">{file.split(/[\\/]/).at(-1)}</p></FormModal>;
  return <FormModal title={t('backup')} description={t('backupHint')} onClose={onClose} wide={false}>
    {formats.map(({ name, extension }) => <section className="settings-card backup-row" key={extension}><strong>{name} (.{extension})</strong><Button onClick={() => void attempt(async () => {
      const path = await save({ defaultPath: 'icedesk-backup.' + extension, filters: [{ name, extensions: [extension] }] });
      if (path) {
        await (extension === 'zip' ? desktop.exportSnapshot(path) : desktop.exportBackup(path));
        useWorkspace.getState().toast({ level: 'success', title: 'saved' });
      }
    })}>{t('export')}</Button><Button onClick={() => void attempt(async () => { const path = await open({ filters: [{ name, extensions: [extension] }] }); if (typeof path === 'string') setFile(path); })}>{t('restore')}</Button></section>)}
    <section className="settings-card backup-row"><strong>{t('v2raynBackup')}</strong><Button onClick={() => void attempt(async () => {
      const path = await open({ filters: [{ name: t('v2raynBackup'), extensions: ['zip', 'db', 'json'] }] });
      if (typeof path === 'string') setV2rayn({ file: path, preview: await desktop.previewV2raynBackup(path) });
    })}>{t('v2raynPreview')}</Button></section>
  </FormModal>;
}

import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { groupNames, groupsInOrder } from '../../lib/profiles';
import { desktop } from '../../lib/tauri';
import { useWorkspace, type PendingImport } from '../../stores/workspace';
import type { ServerStore } from '../../types/models';
import { FormModal, SelectField, ToggleField } from './fields';

export function GroupPicker({ store, value, onChange, required = false }: { store: ServerStore; value: string; onChange: (id: string) => void; required?: boolean }) {
  const { t } = useTranslation();
  return <SelectField label={t('targetGroup')} value={value} onChange={onChange} options={[
    ...(required ? [['', t('chooseGroup')], ['@local', t('local')]] as const : [['', t('local')]] as const),
    ...groupsInOrder(store).map(group => [group.id, group.name] as const),
  ]} />;
}

export default function ImportConfirmModal({ preview, store }: { preview: PendingImport; store: ServerStore }) {
  const { t } = useTranslation();
  const subscription = preview.subscriptionName;
  const [selection, setTarget] = useState(subscription ? '' : preview.defaultTargetGroupId ?? '');
  const [raw, setRaw] = useState(false);
  const targetAvailable = subscription || selection === '@local' || groupNames(store).has(selection);
  const target = targetAvailable ? selection : '';
  const close = useWorkspace.getState().dismissImport;
  const commit = async () => {
    const state = useWorkspace.getState();
    state.setStore(await desktop.commitImport({ token: preview.token, importRaw: raw }, target === '@local' || subscription ? undefined : target));
    state.toast({ level: 'success', title: 'saved' });
  };
  return <FormModal title={t('importTitle')} description={t('importSource', { source: t('source_' + preview.source) })} onClose={close} onSave={commit} saveLabel="confirm" disabled={!target || (subscription ? preview.duplicates > 0 : !raw && preview.valid === 0)} wide={false}>
    <div className="import-stats">{(['valid', 'duplicates', 'invalid'] as const).map(key => <div key={key}><strong>{preview[key]}</strong><span>{t(key)}</span></div>)}</div>
    <div className="import-protocols">{Object.entries(preview.protocols).map(([key, count]) => <span className="protocol-chip" key={key}>{key} · {count}</span>)}</div>
    {subscription ? <SelectField label={t('targetGroup')} value={target} onChange={setTarget} options={ [['', t('chooseGroup')], ['new', t('newSubscription') + ' · ' + subscription]] } /> : <GroupPicker store={store} value={target} onChange={setTarget} required />}
    {preview.canImportRaw && <ToggleField label={t('custom')} checked={raw} onChange={setRaw} />}
  </FormModal>;
}

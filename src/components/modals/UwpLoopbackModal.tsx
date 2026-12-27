import { useDeferredValue, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { attempt } from '../../stores/workspace';
import type { UwpApp } from '../../types/ipc';
import { Button } from '../ui';
import { FormModal, TextField } from './fields';

const microsoftLoginPackages = [
  'microsoft.aad.brokerplugin',
  'microsoft.accountscontrol',
  'microsoft.windows.cloudexperiencehost',
  'microsoft.windowsstore',
  'microsoft.storepurchaseapp',
  'microsoft.xboxidentityprovider',
  'microsoft.microsoftedge',
  'microsoft.win32webviewhost',
] as const;

export default function UwpLoopbackModal({ isAdmin, onClose }: { isAdmin: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const [apps, setApps] = useState<UwpApp[]>();
  const [selected, setSelected] = useState<string[]>([]);
  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);
  useEffect(() => { void attempt(async () => { const list = await desktop.uwpApps(); setApps(list); setSelected(list.filter(item => item.exempt).map(item => item.sid)); }, false); }, []);
  const selectedSet = useMemo(() => new Set(selected), [selected]);
  const filtered = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase();
    if (!q) return apps ?? [];
    return (apps ?? []).filter(item => (item.name + ' ' + item.packageFamily).toLowerCase().includes(q));
  }, [apps, deferredSearch]);
  const microsoftLoginApps = useMemo(() => (apps ?? []).filter(item => {
    const value = `${item.name} ${item.packageFamily}`.toLowerCase();
    return microsoftLoginPackages.some(packageName => value.includes(packageName));
  }), [apps]);
  const all = filtered.length > 0 && filtered.every(item => selectedSet.has(item.sid));
  return <FormModal title={t('uwp')} description={t('uwpHint')} onClose={onClose} disabled={!apps || !isAdmin} onSave={async () => { await desktop.saveUwp(selected); }}>
    <div className="inline-actions"><TextField label={t('searchApps')} value={search} onChange={setSearch} /><Button disabled={!filtered.length} onClick={() => setSelected(current => {
      if (all) {
        const filteredIds = new Set(filtered.map(app => app.sid));
        return current.filter(sid => !filteredIds.has(sid));
      }
      return [...new Set([...current, ...filtered.map(app => app.sid)])];
    })}>{t(all ? 'clear' : 'selectAll')}</Button><Button disabled={!microsoftLoginApps.length || !isAdmin} title={t('uwpMicrosoftLoginHint')} onClick={() => setSelected(current => [...new Set([...current, ...microsoftLoginApps.map(app => app.sid)])])}>{t('uwpMicrosoftLogin')}</Button>{!isAdmin && <Button onClick={() => void attempt(() => desktop.restartElevated())}>{t('restartAdmin')}</Button>}</div>
    <div className="settings-card app-list">{filtered.map(item => <label key={item.sid}><input type="checkbox" checked={selectedSet.has(item.sid)} onChange={event => { const checked = event.target.checked; setSelected(current => checked ? [...current, item.sid] : current.filter(sid => sid !== item.sid)); }} /><span><strong>{item.name}</strong><small>{item.packageFamily}</small></span></label>)}{!filtered.length && <p>{t(apps ? 'noResults' : 'working')}</p>}</div>
  </FormModal>;
}

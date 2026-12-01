import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { attempt } from '../../stores/workspace';
import type { UwpApp } from '../../types/ipc';
import { Button } from '../ui';
import { FormModal, TextField } from './fields';

export default function UwpLoopbackModal({ isAdmin, onClose }: { isAdmin: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const [apps, setApps] = useState<UwpApp[]>();
  const [selected, setSelected] = useState<string[]>([]);
  const [search, setSearch] = useState('');
  useEffect(() => { void attempt(async () => { const list = await desktop.uwpApps(); setApps(list); setSelected(list.filter(item => item.exempt).map(item => item.sid)); }, false); }, []);
  const filtered = (apps ?? []).filter(item => (item.name + ' ' + item.packageFamily).toLowerCase().includes(search.trim().toLowerCase()));
  const all = filtered.length > 0 && filtered.every(item => selected.includes(item.sid));
  return <FormModal title={t('uwp')} description={t('uwpHint')} onClose={onClose} disabled={!apps || !isAdmin} onSave={async () => { await desktop.saveUwp(selected); }}>
    <div className="inline-actions"><TextField label={t('searchApps')} value={search} onChange={setSearch} /><Button disabled={!filtered.length} onClick={() => setSelected(current => all ? current.filter(sid => !filtered.some(app => app.sid === sid)) : [...new Set([...current, ...filtered.map(app => app.sid)])])}>{t(all ? 'clear' : 'selectAll')}</Button>{!isAdmin && <Button onClick={() => void attempt(() => desktop.restartElevated())}>{t('restartAdmin')}</Button>}</div>
    <div className="settings-card app-list">{filtered.map(item => <label key={item.sid}><input type="checkbox" checked={selected.includes(item.sid)} onChange={event => { const checked = event.target.checked; setSelected(current => checked ? [...current, item.sid] : current.filter(sid => sid !== item.sid)); }} /><span><strong>{item.name}</strong><small>{item.packageFamily}</small></span></label>)}{!filtered.length && <p>{t(apps ? 'noResults' : 'working')}</p>}</div>
  </FormModal>;
}

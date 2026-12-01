import { useEffect, useState } from 'react';
import { openUrl } from '@tauri-apps/plugin-opener';
import { useTranslation } from 'react-i18next';
import { bytes, dateTime } from '../../lib/format';
import { desktop } from '../../lib/tauri';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { Bootstrap, GeoVersion, UpdateInfo } from '../../types/ipc';
import { Button } from '../ui';
import { FormModal } from './fields';

const geoNames = ['geoip.dat', 'geosite.dat', 'country.mmdb'];
export const projectPage = 'https://github.com/HlONGlin/IceDesk';

export function GeoList({ versions }: { versions: GeoVersion[] }) {
  const { t } = useTranslation();
  return <ul className="asset-list">{geoNames.map(name => {
    const item = versions.find(entry => entry.name === name);
    return <li key={name}><strong>{name}</strong><span>{item ? bytes(item.bytes) + ' · ' + dateTime((item.modifiedAt ?? 0) * 1000) : t('missingAsset')}</span></li>;
  })}</ul>;
}

export default function AboutUpdateModal({ data, onClose }: { data: Bootstrap; onClose: () => void }) {
  const { t } = useTranslation();
  const [checking, setChecking] = useState(false);
  const [result, setResult] = useState<UpdateInfo>();
  const [geo, setGeo] = useState<GeoVersion[]>();
  const runtime = useWorkspace(state => state.runtime);
  const release = useWorkspace(state => state.release);
  useEffect(() => { void attempt(async () => setGeo(await desktop.geoStatus()), false); }, []);
  const run = (operation: () => Promise<void>) => {
    setChecking(true);
    void attempt(operation).finally(() => setChecking(false));
  };
  return <FormModal title={t('about')} onClose={onClose} wide={false}>
    <section className="settings-card about-card"><img src="/icedesk.svg" width="54" height="54" alt="" /><div><strong>IceDesk {data.version}</strong><p>Mihomo {runtime?.coreVersion ?? '—'}</p></div></section>
    {geo && <GeoList versions={geo} />}
    <div className="inline-actions"><Button disabled={checking} onClick={() => run(async () => {
      const info = await desktop.checkUpdates();
      setResult(info);
      setGeo(info.geoVersions);
      useWorkspace.setState({ release: info.app ?? undefined });
    })}>{checking ? t('working') : t('checkUpdates')}</Button><Button onClick={() => void attempt(() => openUrl(projectPage))}>{t('homepage')}</Button></div>
    {release && <section className="settings-card"><h3>{t('available', { version: release.version })}</h3><p className="release-notes">{release.notes}</p><Button onClick={() => void attempt(() => openUrl(projectPage + '/releases'))}>{t('releasePage')}</Button></section>}
    {result && <section className="settings-card"><p>{t('latestMihomo', { version: result.mihomo.version })}</p>{!release && <p>{t('noAppUpdate')}</p>}<div className="inline-actions"><Button disabled={checking} onClick={() => run(async () => { useWorkspace.getState().setSnapshot(await desktop.installCore()); setGeo(await desktop.geoStatus()); })}>{t('downloadCore')}</Button><Button disabled={checking} onClick={() => run(async () => { await desktop.updateGeo(); setGeo(await desktop.geoStatus()); })}>{t('updateGeo')}</Button></div></section>}
  </FormModal>;
}

import { useEffect, useState } from 'react';
import { save } from '@tauri-apps/plugin-dialog';
import { writeImage } from '@tauri-apps/plugin-clipboard-manager';
import QRCode from 'qrcode';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { copy } from '../../lib/workspaceActions';
import { attempt, useWorkspace } from '../../stores/workspace';
import { Button } from '../ui';
import { FormModal, TextArea } from './fields';

export default function ShareQrModal({ ids, onClose }: { ids: string[]; onClose: () => void }) {
  const { t } = useTranslation();
  const [urls, setUrls] = useState<string[]>([]);
  const [index, setIndex] = useState(0);
  const [qr, setQr] = useState('');
  const [qrFailed, setQrFailed] = useState(false);
  const url = urls[index] ?? '';
  useEffect(() => { void attempt(async () => setUrls(await desktop.shareUrls(ids)), false); }, [ids]);
  useEffect(() => {
    let active = true;
    setQr('');
    setQrFailed(false);
    if (url) {
      const style = getComputedStyle(document.documentElement);
      void QRCode.toDataURL(url, { width: 320, margin: 4, errorCorrectionLevel: 'M', color: { dark: style.getPropertyValue('--ice-qr-dark').trim(), light: style.getPropertyValue('--ice-qr-light').trim() } }).then(value => { if (active) setQr(value); }).catch(() => { if (active) setQrFailed(true); });
    }
    return () => { active = false; };
  }, [url]);
  return <FormModal title={t('share')} onClose={onClose} wide={false}>
    {urls.length > 1 && <div className="inline-actions"><Button disabled={index === 0} onClick={() => setIndex(index - 1)}>{t('previous')}</Button><span>{index + 1} / {urls.length}</span><Button disabled={index + 1 >= urls.length} onClick={() => setIndex(index + 1)}>{t('next')}</Button></div>}
    {qr ? <img className="share-qr" src={qr} alt={t('share')} /> : qrFailed && <p role="status">{t('qrTooLong')}</p>}
    <TextArea label={t('shareLink')} rows={3} value={url} readOnly />
    <div className="inline-actions"><Button disabled={!url} onClick={() => void attempt(() => copy(url))}>{t('copyLink')}</Button><Button disabled={!qr} onClick={() => void attempt(async () => {
      const payload = qr.split(',')[1];
      if (!payload) return;
      await writeImage(Uint8Array.from(atob(payload), char => char.charCodeAt(0)));
      useWorkspace.getState().toast({ level: 'success', title: 'copied' });
    })}>{t('copyImage')}</Button><Button disabled={!qr} onClick={() => void attempt(async () => { const path = await save({ defaultPath: 'icedesk-qr.png', filters: [{ name: 'PNG', extensions: ['png'] }] }); const payload = qr.split(',')[1]; if (path && payload) await desktop.saveFile(path, payload, true); })}>{t('saveImage')}</Button></div>
  </FormModal>;
}

import { getCurrentWindow } from '@tauri-apps/api/window';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { isTauri } from '../../lib/tauri';

/** Windows uses a frameless main window; the web UI draws the caption buttons. */
export const customTitleBar = isTauri() && typeof navigator !== 'undefined' && /Windows/i.test(navigator.userAgent);

export default function WindowControls() {
  const { t } = useTranslation();
  const [maximized, setMaximized] = useState(false);
  useEffect(() => {
    if (!customTitleBar) return;
    const win = getCurrentWindow();
    let disposed = false;
    let unlisten: (() => void) | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const sync = () => void win.isMaximized().then(value => { if (!disposed) setMaximized(value); }).catch(() => {});
    const onResize = () => {
      if (timer) return;
      timer = setTimeout(() => { timer = undefined; sync(); }, 120);
    };
    sync();
    void win.onResized(onResize).then(stop => { if (disposed) stop(); else unlisten = stop; }).catch(() => {});
    return () => { disposed = true; clearTimeout(timer); unlisten?.(); };
  }, []);
  if (!customTitleBar) return null;
  const win = getCurrentWindow();
  return <div className="window-controls">
    <button type="button" className="caption-button" aria-label={t('minimize')} title={t('minimize')} onClick={() => void win.minimize()}>
      <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><path d="M0 5h10" stroke="currentColor" strokeWidth="1" /></svg>
    </button>
    <button type="button" className="caption-button" aria-label={t(maximized ? 'restoreWindow' : 'maximize')} title={t(maximized ? 'restoreWindow' : 'maximize')} onClick={() => void win.toggleMaximize()}>
      {maximized
        ? <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1"><rect x="0.5" y="2.5" width="7" height="7" rx="1" /><path d="M2.5 2.5V1.5a1 1 0 0 1 1-1h5a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1h-1" /></svg>
        : <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1"><rect x="0.5" y="0.5" width="9" height="9" rx="1.2" /></svg>}
    </button>
    <button type="button" className="caption-button caption-close" aria-label={t('close')} title={t('close')} onClick={() => void win.close()}>
      <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><path d="M0.5 0.5l9 9M9.5 0.5l-9 9" stroke="currentColor" strokeWidth="1.05" /></svg>
    </button>
  </div>;
}

import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

const root = createRoot(document.getElementById('root')!);

if (location.hash === '#tray') {
  const initialStatePromise = import('@tauri-apps/api/core')
    .then(({ invoke }) => invoke('tray_menu_state'))
    .catch(() => undefined);
  void Promise.all([
    import('./styles/tokens.css'),
    import('./components/layout/TrayMenu'),
  ]).then(([, { default: TrayMenu }]) => {
    root.render(<StrictMode><TrayMenu initialStatePromise={initialStatePromise as never} /></StrictMode>);
  });
} else if (location.hash === '#floating') {
  void Promise.all([
    import('./styles/tokens.css'),
    import('./components/layout/FloatingBall'),
  ]).then(([, { default: FloatingBall }]) => {
    root.render(<StrictMode><FloatingBall /></StrictMode>);
  });
} else {
  // Eagerly kick off IPC bootstrap in parallel with stylesheet, chunk evaluation & React mount
  void import('./lib/tauri').then(({ desktop, isTauri }) => {
    if (isTauri()) void desktop.bootstrap().catch(() => {});
  });
  void Promise.all([
    import('./styles/globals.css'),
    import('./App'),
  ]).then(([, { default: App }]) => {
    root.render(<StrictMode><App /></StrictMode>);
  });
}

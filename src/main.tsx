import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { desktop, isTauri } from './lib/tauri';
import './styles/globals.css';

const root = createRoot(document.getElementById('root')!);

if (location.hash === '#tray') {
  void import('./components/layout/TrayMenu').then(({ default: TrayMenu }) => {
    root.render(<StrictMode><TrayMenu /></StrictMode>);
  });
} else {
  // Eagerly kick off IPC bootstrap in parallel with chunk evaluation & React mount
  if (isTauri()) void desktop.bootstrap().catch(() => {});
  void import('./App').then(({ default: App }) => {
    root.render(<StrictMode><App /></StrictMode>);
  });
}

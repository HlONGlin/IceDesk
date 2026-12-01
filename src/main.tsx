import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './styles/globals.css';

const root = createRoot(document.getElementById('root')!);

if (location.hash === '#tray') {
  void import('./components/layout/TrayMenu').then(({ default: TrayMenu }) => {
    root.render(<StrictMode><TrayMenu /></StrictMode>);
  });
} else {
  void import('./App').then(({ default: App }) => {
    root.render(<StrictMode><App /></StrictMode>);
  });
}

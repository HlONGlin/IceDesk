import { lazy, Suspense, useEffect, useState } from 'react';
import { Activity, AlertCircle, CircleCheck, Info, LoaderCircle, TriangleAlert, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { getCurrentWindow } from '@tauri-apps/api/window';
import MainWorkspace from './components/layout/MainWorkspace';
import StatusBar from './components/layout/StatusBar';
import TopMenuBar from './components/layout/TopMenuBar';
import WindowControls, { customTitleBar } from './components/layout/WindowControls';
import { Button, Empty, IconButton } from './components/ui';
import { useKeyboardShortcuts } from './hooks/useKeyboardShortcuts';
import { useTauriEvents } from './hooks/useTauriEvents';
import { errorMessage } from './i18n';
import { desktop, isTauri } from './lib/tauri';
import { watchTheme } from './lib/theme';
import { useWorkspace } from './stores/workspace';
import type { Bootstrap } from './types/ipc';

const loadWorkspaceModals = () => import('./components/modals/WorkspaceModals');
const WorkspaceModals = lazy(loadWorkspaceModals);
const PerformanceDashboard = lazy(() => import('./components/PerformanceDashboard'));
const showPerfOverlay = typeof window !== 'undefined' && new URLSearchParams(window.location.search).has('perf');

function WorkspaceDialogs({ data }: { data: Bootstrap }) {
  const open = useWorkspace(state => Boolean(state.modal || state.imports.length));
  useEffect(() => {
    const preload = () => { void loadWorkspaceModals().catch(() => {}); };
    if (typeof globalThis.requestIdleCallback === 'function') {
      const idle = globalThis.requestIdleCallback(preload, { timeout: 1000 });
      return () => globalThis.cancelIdleCallback(idle);
    }
    const timer = setTimeout(preload, 500);
    return () => clearTimeout(timer);
  }, []);
  return open && <Suspense fallback={null}><WorkspaceModals data={data} /></Suspense>;
}

function WorkspaceStatus() {
  const { t } = useTranslation();
  const error = useWorkspace(state => state.runtime?.lastError);
  const busy = useWorkspace(state => state.busy > 0);
  return <>
    {busy && <div className="busy-line" role="progressbar" aria-label={t('status')} />}
    {error && <div className="runtime-error" role="status"><AlertCircle size={15} />{errorMessage(error, t)}</div>}
  </>;
}

function WorkspaceToasts() {
  const { t } = useTranslation();
  const toasts = useWorkspace(state => state.toasts);
  return <div className="toast-stack" aria-live="polite">{toasts.map(toast => {
    const Icon = toast.level === 'error' ? AlertCircle : toast.level === 'warning' ? TriangleAlert : toast.level === 'success' ? CircleCheck : Info;
    return <div key={toast.id} className="toast" data-level={toast.level}><span className="toast-icon"><Icon size={16} /></span><div className="toast-text"><strong>{t(toast.title)}</strong>{toast.detail && <p>{errorMessage(toast.detail, t)}</p>}</div><IconButton label={t('close')} onClick={() => useWorkspace.setState(state => ({ toasts: state.toasts.filter(item => item.id !== toast.id) }))}><X size={14} /></IconButton></div>;
  })}</div>;
}

export default function App() {
  const { t, i18n } = useTranslation();
  const data = useWorkspace(state => state.data);
  const [failed, setFailed] = useState(false);
  const [retry, setRetry] = useState(0);
  const native = isTauri();
  useKeyboardShortcuts();
  useTauriEvents();
  useEffect(() => {
    if (!native) return;
    let mounted = true;
    const runtimeAtRequest = useWorkspace.getState().runtime ?? null;
    void desktop.bootstrap().then(value => {
      if (mounted) useWorkspace.getState().setData(value, runtimeAtRequest);
    }).catch(() => { if (mounted) setFailed(true); });
    return () => { mounted = false; };
  }, [native, retry]);
  const theme = data?.appSettings.theme ?? 'LIGHT_BLUE';
  const nightMode = data?.appSettings.nightMode ?? 'FOLLOW_SYSTEM';
  const textSize = data?.appSettings.textSize ?? 'MEDIUM';
  const language = data?.appSettings.language ?? 'zh-CN';
  const syncNativeTheme = native && data?.platform === 'windows';
  useEffect(() => { void i18n.changeLanguage(language); }, [language, i18n]);
  useEffect(() => watchTheme({ theme, nightMode, textSize, language }, syncNativeTheme ? mode => {
    void getCurrentWindow().setTheme(mode).catch(() => {});
  } : undefined), [theme, nightMode, textSize, language, syncNativeTheme]);
  if (!data) return <div className="boot-shell">{customTitleBar && <div className="boot-titlebar" data-tauri-drag-region><WindowControls /></div>}<Empty icon={native && !failed ? <LoaderCircle size={26} className="spinning" /> : <Activity size={26} />} title={t(!native ? 'browser' : failed ? 'loadFailed' : 'starting')}>
    {failed && <Button onClick={() => { setFailed(false); setRetry(old => old + 1); }}>{t('retry')}</Button>}
  </Empty></div>;
  return <div className="app-shell">
    <TopMenuBar data={data} />
    <WorkspaceStatus />
    <MainWorkspace data={data} />
    <StatusBar data={data} />
    <WorkspaceDialogs data={data} />
    <WorkspaceToasts />
    {showPerfOverlay && <Suspense fallback={null}><PerformanceDashboard /></Suspense>}
  </div>;
}

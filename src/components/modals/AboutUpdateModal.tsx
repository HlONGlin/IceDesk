import { useEffect, useState } from 'react';
import { openUrl } from '@tauri-apps/plugin-opener';
import { AlertCircle, Check, CheckCircle2, Cpu, Download, ExternalLink, Globe, Loader2, RefreshCw, Search, ShieldCheck, Sparkles, Wifi, Zap } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { bytes, dateTime } from '../../lib/format';
import { desktop } from '../../lib/tauri';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { Bootstrap, GeoVersion, UpdateInfo, UpdateProgress, UpdateStage } from '../../types/ipc';
import { Button } from '../ui';
import { FormModal } from './fields';

const geoNames = ['geoip.dat', 'geosite.dat', 'country.mmdb'];
export const projectPage = 'https://github.com/HlONGlin/IceDesk';

export function safeReleasePage(value?: string) {
  const fallback = projectPage + '/releases';
  try {
    const url = new URL(value ?? '');
    if (url.origin === 'https://github.com' && !url.username && !url.password &&
        url.pathname.toLowerCase().startsWith('/hlonglin/icedesk/releases/')) return url.href;
  } catch { /* Missing or malformed release metadata. */ }
  return fallback;
}

const FLOW_STEPS = [
  { id: 'check', labelKey: 'updateStepCheck', icon: Search },
  { id: 'download', labelKey: 'updateStepDownload', icon: Download },
  { id: 'verify', labelKey: 'updateStepVerify', icon: ShieldCheck },
  { id: 'install', labelKey: 'updateStepInstall', icon: Sparkles },
] as const;

function activeStepIndex(stage: UpdateStage): number {
  switch (stage) {
    case 'checking': return 0;
    case 'downloading': return 1;
    case 'verifying':
    case 'extracting': return 2;
    case 'installing': return 3;
    case 'done': return 4;
    case 'error': return -1;
  }
}

function stageLabelKey(stage: UpdateStage): string {
  switch (stage) {
    case 'checking': return 'updateStageChecking';
    case 'downloading': return 'updateStageDownloading';
    case 'verifying': return 'updateStageVerifying';
    case 'extracting': return 'updateStageExtracting';
    case 'installing': return 'updateStageInstalling';
    case 'done': return 'updateStageDone';
    case 'error': return 'updateStageError';
  }
}

function targetLabelKey(target: UpdateProgress['target']): string {
  switch (target) {
    case 'check': return 'updateTargetCheck';
    case 'app': return 'updateTargetApp';
    case 'core': return 'updateTargetCore';
    case 'geo': return 'updateTargetGeo';
  }
}

function progressPercent(progress: UpdateProgress): number | undefined {
  if (progress.stage === 'done') return 100;
  if (progress.stage === 'verifying') return 92;
  if (progress.stage === 'extracting') return 95;
  if (progress.stage === 'installing') return 98;
  if (progress.stage === 'downloading') {
    if (progress.total && progress.total > 0) {
      return Math.min(90, Math.max(2, Math.round((progress.downloaded / progress.total) * 90)));
    }
    if (progress.totalFiles > 0) {
      return Math.min(88, Math.max(4, Math.round((progress.completedFiles / progress.totalFiles) * 88)));
    }
  }
  return undefined;
}

export function UpdateProgressCard({ progress }: { progress?: UpdateProgress }) {
  const { t } = useTranslation();
  if (!progress) return null;
  const stepIdx = activeStepIndex(progress.stage);
  const percent = progressPercent(progress);
  const indeterminate = !progress.done && percent === undefined;
  const isError = progress.stage === 'error';
  const isDone = progress.stage === 'done';
  const speedText = progress.speedBps > 0 ? bytes(progress.speedBps) + '/s' : undefined;
  const sizeText = progress.downloaded > 0
    ? (progress.total ? `${bytes(progress.downloaded)} / ${bytes(progress.total)}` : bytes(progress.downloaded))
    : undefined;
  const fileCounter = progress.totalFiles > 1 ? `${progress.completedFiles}/${progress.totalFiles}` : undefined;

  return (
    <section
      className={'update-progress-card' + (isDone ? ' is-done' : '') + (isError ? ' is-error' : '')}
      aria-live="polite"
    >
      <div className="update-progress-head">
        <div className="update-progress-title">
          {isDone ? <CheckCircle2 size={16} className="update-icon-done" />
            : isError ? <AlertCircle size={16} className="update-icon-error" />
              : <Loader2 size={16} className="update-icon-spin" />}
          <strong>{t(targetLabelKey(progress.target))}</strong>
          <span className="update-stage-text">{t(stageLabelKey(progress.stage))}</span>
        </div>
        <span className={'update-route-pill' + (progress.viaProxy ? ' is-proxy' : '')}>
          {progress.viaProxy ? <Zap size={12} /> : <Wifi size={12} />}
          {t(progress.viaProxy ? 'updateViaProxyActive' : 'updateDirectMode')}
        </span>
      </div>

      {progress.target !== 'check' && (
        <div className="update-stepper" role="list" aria-label={t('checkUpdates')}>
          {FLOW_STEPS.map((step, index) => {
            const StepIcon = step.icon;
            const completed = isDone || (stepIdx > index);
            const active = !isDone && !isError && stepIdx === index;
            return (
              <div
                key={step.id}
                role="listitem"
                className={'update-step' + (completed ? ' is-completed' : '') + (active ? ' is-active' : '')}
              >
                <span className="update-step-dot">
                  {completed ? <Check size={12} /> : <StepIcon size={12} />}
                </span>
                <span className="update-step-label">{t(step.labelKey)}</span>
                {index < FLOW_STEPS.length - 1 && <span className="update-step-line" aria-hidden="true" />}
              </div>
            );
          })}
        </div>
      )}

      <div
        className={'update-bar-track' + (indeterminate ? ' is-indeterminate' : '')}
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
      >
        <div
          className="update-bar-fill"
          style={indeterminate ? undefined : { width: (percent ?? 0) + '%' }}
        />
      </div>

      <div className="update-progress-meta">
        <span className="update-meta-item" title={progress.item}>
          {progress.item || '—'}
          {fileCounter && <span className="update-file-counter">{fileCounter}</span>}
        </span>
        <span className="update-meta-metrics">
          {speedText && <span className="update-metric-speed">{speedText}</span>}
          {sizeText && <span>{sizeText}</span>}
          {percent !== undefined && !isError && <strong className="update-metric-pct">{percent}%</strong>}
        </span>
      </div>
    </section>
  );
}

export function GeoList({ versions }: { versions: GeoVersion[] }) {
  const { t } = useTranslation();
  return (
    <ul className="asset-list update-asset-list">
      {geoNames.map(name => {
        const item = versions.find(entry => entry.name === name);
        return (
          <li key={name}>
            <span className="asset-name-cell">
              <i className={'asset-dot' + (item ? ' is-ready' : ' is-missing')} />
              <strong>{name}</strong>
            </span>
            <span className="asset-meta-cell">
              {item ? `${bytes(item.bytes)} · ${dateTime((item.modifiedAt ?? 0) * 1000)}` : t('missingAsset')}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

export default function AboutUpdateModal({ data, onClose }: { data: Bootstrap; onClose: () => void }) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState<'check' | 'app' | 'core' | 'geo' | undefined>();
  const [result, setResult] = useState<UpdateInfo>();
  const [geo, setGeo] = useState<GeoVersion[]>();
  const runtime = useWorkspace(state => state.runtime);
  const release = useWorkspace(state => state.release);
  const updateProgress = useWorkspace(state => state.updateProgress);
  const proxyActive = Boolean(runtime?.running);

  useEffect(() => {
    void attempt(async () => setGeo(await desktop.geoStatus()), false);
  }, []);

  const run = (kind: 'check' | 'app' | 'core' | 'geo', operation: () => Promise<void>) => {
    setBusy(kind);
    void attempt(operation).finally(() => setBusy(undefined));
  };

  return (
    <FormModal className="about-update-modal" title={t('about')} onClose={onClose} wide={false}>
      <section className="update-hero">
        <div className="update-hero-brand">
          <div className="update-hero-icon">
            <img src="/icedesk.svg" width="48" height="48" alt="" />
          </div>
          <div className="update-hero-info">
            <div className="update-hero-title">
              <strong>IceDesk</strong>
              <span className="update-version-pill">v{data.version}</span>
            </div>
            <p className="update-hero-sub">Mihomo {runtime?.coreVersion ?? '—'}</p>
          </div>
        </div>
        <div className="update-hero-actions">
          <Button
            variant="primary"
            disabled={Boolean(busy)}
            onClick={() => run('check', async () => {
              const info = await desktop.checkUpdates();
              setResult(info);
              setGeo(info.geoVersions);
              useWorkspace.setState({ release: info.app ?? undefined });
            })}
          >
            <RefreshCw size={14} className={busy === 'check' ? 'update-icon-spin' : undefined} />
            {busy === 'check' ? t('working') : t('checkUpdates')}
          </Button>
          <Button variant="ghost" onClick={() => void attempt(() => openUrl(projectPage))}>
            <ExternalLink size={14} />
            {t('homepage')}
          </Button>
        </div>
      </section>

      <div className={'update-channel-banner' + (proxyActive ? ' is-proxy' : '')}>
        <span className="update-channel-badge">
          {proxyActive ? <Zap size={13} /> : <Wifi size={13} />}
          {t(proxyActive ? 'updateViaProxyActive' : 'updateDirectMode')}
          {proxyActive && runtime?.activeServerName && <> · {runtime.activeServerName}</>}
        </span>
        <span className="update-channel-hint">
          {t(proxyActive ? 'updateRouteHintProxy' : 'updateRouteHintDirect')}
        </span>
      </div>

      <UpdateProgressCard progress={updateProgress} />

      {release ? (
        <section className="update-card update-card-highlight">
          <div className="update-card-head">
            <div className="update-card-title">
              <Sparkles size={16} />
              <h3>{t('available', { version: release.version })}</h3>
            </div>
            <div className="inline-actions">
              {data.platform === 'windows' && (
                <Button
                  variant="primary"
                  disabled={Boolean(busy)}
                  onClick={() => run('app', async () => {
                    const version = await desktop.updateApp();
                    useWorkspace.getState().toast({ level: 'success', title: 'updateAppRestarting', detail: version });
                  })}
                >
                  {busy === 'app' ? <Loader2 size={14} className="update-icon-spin" /> : <Download size={14} />}
                  {busy === 'app' ? t('working') : t('updateAppNow')}
                </Button>
              )}
              <Button variant="ghost" onClick={() => void attempt(() => openUrl(safeReleasePage(release.releasePage)))}>
                <ExternalLink size={14} />
                {t('releasePage')}
              </Button>
            </div>
          </div>
          {release.notes && <p className="release-notes">{release.notes}</p>}
        </section>
      ) : result && (
        <section className="update-card update-card-compact">
          <div className="update-card-head">
            <div className="update-card-title">
              <CheckCircle2 size={16} className="update-icon-done" />
              <span>{t('noAppUpdate')}</span>
            </div>
            <span className="update-status-tag is-ok">{t('updateUpToDate')}</span>
          </div>
        </section>
      )}

      <section className="update-card">
        <div className="update-card-head">
          <div className="update-card-title">
            <Cpu size={16} />
            <div>
              <h3>{t('updateTargetCore')}</h3>
              <p className="update-card-sub">
                {t('updateCurrentVersion')}: <code>{runtime?.coreVersion ?? '—'}</code>
                {result?.mihomo.version && <> · {t('updateLatestVersion')}: <code>{result.mihomo.version}</code></>}
              </p>
            </div>
          </div>
          <Button
            disabled={Boolean(busy)}
            onClick={() => run('core', async () => {
              useWorkspace.getState().setSnapshot(await desktop.installCore());
              setGeo(await desktop.geoStatus());
            })}
          >
            <Download size={14} />
            {t('downloadCore')}
          </Button>
        </div>
      </section>

      <section className="update-card">
        <div className="update-card-head">
          <div className="update-card-title">
            <Globe size={16} />
            <h3>{t('updateTargetGeo')}</h3>
          </div>
          <Button
            disabled={Boolean(busy)}
            onClick={() => run('geo', async () => {
              await desktop.updateGeo();
              setGeo(await desktop.geoStatus());
            })}
          >
            <RefreshCw size={14} className={busy === 'geo' ? 'update-icon-spin' : undefined} />
            {t('updateGeo')}
          </Button>
        </div>
        {geo && <GeoList versions={geo} />}
      </section>
    </FormModal>
  );
}

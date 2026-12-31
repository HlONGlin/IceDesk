import { open as openDialog } from '@tauri-apps/plugin-dialog';
import {
  AlertTriangle,
  AppWindow,
  Ban,
  FolderOpen,
  GitMerge,
  Globe,
  Lock,
  Plus,
  Radar,
  RefreshCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Split,
  Trash2,
  Zap,
} from 'lucide-react';
import { enginePresentation } from '../../lib/runtimePresentation';
import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { isElevationError } from '../../i18n';
import { desktop } from '../../lib/tauri';
import { changeCore } from '../../lib/workspaceActions';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { AppLockStatus, Bootstrap, LocalApp, RelatedProcess } from '../../types/ipc';
import type { AppLockAction, AppLockMatchKind, AppLockRule } from '../../types/models';
import { Button, IceSwitch, IconButton } from '../ui';
import { FormModal, SelectField, ToggleField } from './fields';
import { TargetField, useTargetCatalog } from './TargetField';

function normalizeKey(kind: AppLockMatchKind, target: string) {
  return kind + ':' + target.trim().replace(/\//g, '\\').replace(/\\+$/, '').toLowerCase();
}

function parentDirOf(path: string) {
  const clean = path.replace(/\//g, '\\').replace(/\\+$/, '');
  const idx = clean.lastIndexOf('\\');
  return idx > 2 ? clean.slice(0, idx) : clean;
}

function isAbsoluteExePath(path: string) {
  const clean = path.trim();
  return (clean.includes('\\') || clean.includes('/')) && clean.toLowerCase().endsWith('.exe');
}

function isAbsolutePath(path: string) {
  const clean = path.trim();
  return /^[a-zA-Z]:[\\/]/.test(clean) || clean.startsWith('\\\\') || clean.startsWith('/');
}

function baseNameOf(path: string) {
  const clean = path.replace(/\//g, '\\').replace(/\\+$/, '');
  const idx = clean.lastIndexOf('\\');
  return idx >= 0 ? clean.slice(idx + 1) : clean;
}

export default function AppLockModal({ data, onClose }: { data: Bootstrap; onClose: () => void }) {
  const { t } = useTranslation();
  const runtime = useWorkspace(state => state.runtime) ?? data.runtimeStatus;
  const targets = useTargetCatalog(data.store, 'routing');

  const [enabled, setEnabled] = useState(data.desktopSettings.appLocksEnabled ?? true);
  const [closeConnections, setCloseConnections] = useState(data.desktopSettings.appLockCloseConnections ?? true);
  const [strictUnknown, setStrictUnknown] = useState(data.desktopSettings.appLockStrictUnknown ?? false);
  const [bypassLan, setBypassLan] = useState(data.desktopSettings.appLockBypassLan ?? true);
  const [rules, setRules] = useState<AppLockRule[]>(() => (data.desktopSettings.appLocks ?? []).map(r => ({ ...r })));

  const [ruleFilter, setRuleFilter] = useState<'ALL' | AppLockAction>('ALL');
  const [pickerTab, setPickerTab] = useState<'running' | 'installed'>('running');
  const [search, setSearch] = useState('');
  const [manualName, setManualName] = useState('');
  const [pickTarget, setPickTarget] = useState('');
  const [apps, setApps] = useState<LocalApp[]>();
  const [loadingApps, setLoadingApps] = useState(false);
  const [icons, setIcons] = useState<Record<string, string>>({});
  const [status, setStatus] = useState<AppLockStatus>();
  const [expandedRuleId, setExpandedRuleId] = useState<string>();
  const [trackingRuleId, setTrackingRuleId] = useState<string>();
  const [knownExeByRule, setKnownExeByRule] = useState<Record<string, string>>({});

  const deferredSearch = useDeferredValue(search.trim().toLowerCase());

  const loadApps = useCallback(async () => {
    setLoadingApps(true);
    try {
      const list = await desktop.listLocalApps();
      setApps(list);
      const nextIcons: Record<string, string> = {};
      for (const app of list) {
        if (app.iconDataUrl) nextIcons[app.path.toLowerCase()] = app.iconDataUrl;
      }
      if (Object.keys(nextIcons).length) {
        setIcons(prev => ({ ...prev, ...nextIcons }));
      }
    } finally {
      setLoadingApps(false);
    }
  }, []);

  const loadStatus = useCallback(async () => {
    const next = await attempt(() => desktop.getAppLockStatus(), false);
    if (next) setStatus(next);
  }, []);

  const lockRelatedProcess = (parentRule: AppLockRule, item: RelatedProcess) => {
    addOrUpdateApp(
      {
        name: item.name,
        processName: item.processName,
        path: item.path,
        dir: item.dir,
        source: 'running',
        running: true,
        pid: item.pid,
        iconDataUrl: item.iconDataUrl,
      },
      parentRule.action,
      'PROCESS_PATH',
      parentRule.action === 'PROXY' ? (parentRule.outboundTargetId ?? null) : null,
    );
  };

  const addRelated = (parentRule: AppLockRule, items: RelatedProcess[]) => {
    for (const item of items) {
      lockRelatedProcess(parentRule, item);
    }
    useWorkspace.getState().toast({
      level: 'success',
      title: t('appLockTrackAddedToast', { count: items.length }),
    });
  };

  useEffect(() => {
    void attempt(loadApps, false);
    void loadStatus();
    let active = true;
    let inFlight = false;
    const timer = window.setInterval(() => {
      if (!active || inFlight || document.hidden) return;
      inFlight = true;
      void desktop.getAppLockStatus()
        .then(next => { if (active) setStatus(next); })
        .catch(() => {})
        .finally(() => { inFlight = false; });
    }, 2500);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [loadApps, loadStatus]);

  useEffect(() => {
    const paths = rules
      .filter(r => r.matchKind === 'PROCESS_PATH' && r.target.trim())
      .map(r => r.target.trim())
      .filter(p => !icons[p.toLowerCase()]);
    if (!paths.length) return;
    void attempt(async () => {
      const fetched = await desktop.getAppIcons(paths);
      const normalized: Record<string, string> = {};
      for (const [k, v] of Object.entries(fetched)) normalized[k.toLowerCase()] = v;
      if (Object.keys(normalized).length) {
        setIcons(prev => ({ ...prev, ...normalized }));
      }
    }, false);
  }, [rules, icons]);

  const ruleMap = useMemo(() => {
    const map = new Map<string, AppLockRule>();
    for (const rule of rules) {
      map.set(normalizeKey(rule.matchKind, rule.target), rule);
    }
    return map;
  }, [rules]);

  const conflicts = useMemo(() => {
    const seen = new Map<string, string>();
    const bad = new Set<string>();
    for (const rule of rules) {
      if (!rule.enabled || !rule.target.trim()) continue;
      const key = normalizeKey(rule.matchKind, rule.target);
      const sig = [rule.action, rule.action === 'PROXY' ? (rule.outboundTargetId ?? '') : '', String(rule.includeChildren)].join('|');
      const prev = seen.get(key);
      if (prev && prev !== sig) bad.add(key);
      else seen.set(key, sig);
    }
    return bad;
  }, [rules]);

  const filteredRules = useMemo(() => {
    if (ruleFilter === 'ALL') return rules;
    return rules.filter(r => r.action === ruleFilter);
  }, [rules, ruleFilter]);

  const discoveredApps = useMemo(() => {
    const source = (apps ?? []).filter(app => (pickerTab === 'running' ? app.running : !app.running || app.source === 'installed'));
    if (!deferredSearch) return source;
    return source.filter(app =>
      (app.name + ' ' + app.processName + ' ' + app.path).toLowerCase().includes(deferredSearch),
    );
  }, [apps, pickerTab, deferredSearch]);

  const addOrUpdateApp = (
    app: LocalApp,
    action: AppLockAction,
    matchKind: AppLockMatchKind = 'PROCESS_PATH',
    targetOutbound?: string | null,
  ) => {
    const target = matchKind === 'PROCESS_DIR' ? (app.dir || app.path) : matchKind === 'PROCESS_NAME' ? (app.processName || app.name) : app.path;
    if (!target.trim()) return;
    const outboundTargetId = action === 'PROXY'
      ? (targetOutbound !== undefined ? (targetOutbound || null) : (pickTarget || null))
      : null;
    const key = normalizeKey(matchKind, target);
    setRules(current => {
      const existing = current.find(r => normalizeKey(r.matchKind, r.target) === key);
      if (existing) {
        return current.map(r => r.id === existing.id
          ? {
              ...r,
              action,
              enabled: true,
              outboundTargetId: action === 'PROXY' ? (outboundTargetId ?? r.outboundTargetId ?? null) : null,
            }
          : r);
      }
      const id = crypto.randomUUID();
      if (app.path && isAbsoluteExePath(app.path)) {
        setKnownExeByRule(prev => ({ ...prev, [id]: app.path }));
      }
      const next: AppLockRule = {
        id,
        name: app.name || baseNameOf(target),
        enabled: true,
        matchKind,
        target,
        processName: app.processName || (matchKind === 'PROCESS_NAME' ? target : ''),
        action,
        outboundTargetId,
        includeChildren: false,
      };
      return [next, ...current];
    });
    if (app.iconDataUrl && app.path) {
      setIcons(prev => ({ ...prev, [app.path.toLowerCase()]: app.iconDataUrl! }));
    }
  };

  const browseExecutable = async (action: AppLockAction) => {
    const picked = await openDialog({
      multiple: false,
      directory: false,
      filters: [{ name: t('executables'), extensions: ['exe'] }],
    });
    if (!picked || Array.isArray(picked)) return;
    const inspected = await attempt(() => desktop.inspectLocalApp(picked));
    if (inspected) addOrUpdateApp(inspected, action, 'PROCESS_PATH');
  };

  const browseFolder = async (action: AppLockAction) => {
    const picked = await openDialog({ multiple: false, directory: true });
    if (!picked || Array.isArray(picked)) return;
    const inspected = await attempt(() => desktop.inspectLocalApp(picked));
    if (inspected) addOrUpdateApp(inspected, action, 'PROCESS_DIR');
  };

  const addManualProcessName = (action: AppLockAction) => {
    const raw = manualName.trim().replace(/^["']|["']$/g, '');
    if (!raw || raw.includes('\\') || raw.includes('/')) return;
    const normalized = raw.toLowerCase().endsWith('.exe') ? raw : raw + '.exe';
    addOrUpdateApp(
      {
        name: normalized.replace(/\.exe$/i, ''),
        processName: normalized,
        path: normalized,
        dir: '',
        source: 'manual',
        running: false,
        pid: null,
        iconDataUrl: null,
      },
      action,
      'PROCESS_NAME',
    );
    setManualName('');
  };

  const updateRule = (id: string, patch: Partial<AppLockRule>) => {
    setRules(current => current.map(rule => {
      if (rule.id !== id) return rule;
      const next = { ...rule, ...patch };
      if (patch.action === 'DIRECT' || patch.action === 'BLOCK') next.outboundTargetId = null;
      return next;
    }));
  };

  const switchRuleMatchKind = async (rule: AppLockRule, nextKind: AppLockMatchKind) => {
    if (rule.matchKind === nextKind) return;
    const originalExe = knownExeByRule[rule.id] ?? (rule.matchKind === 'PROCESS_PATH' && isAbsoluteExePath(rule.target) ? rule.target : undefined);
    if (rule.matchKind === 'PROCESS_PATH' && isAbsoluteExePath(rule.target)) {
      setKnownExeByRule(prev => ({ ...prev, [rule.id]: rule.target }));
    }
    if (nextKind === 'PROCESS_PATH') {
      if (originalExe) {
        updateRule(rule.id, { matchKind: nextKind, target: originalExe, processName: baseNameOf(originalExe) });
        return;
      }
      const picked = await openDialog({
        multiple: false,
        directory: false,
        filters: [{ name: t('executables'), extensions: ['exe'] }],
      });
      if (!picked || Array.isArray(picked)) return;
      const inspected = await attempt(() => desktop.inspectLocalApp(picked));
      if (!inspected) return;
      setKnownExeByRule(prev => ({ ...prev, [rule.id]: inspected.path }));
      if (inspected.iconDataUrl) {
        setIcons(prev => ({ ...prev, [inspected.path.toLowerCase()]: inspected.iconDataUrl! }));
      }
      updateRule(rule.id, { matchKind: nextKind, target: inspected.path, processName: inspected.processName, name: rule.name || inspected.name });
      return;
    }
    if (nextKind === 'PROCESS_DIR') {
      if (originalExe) {
        updateRule(rule.id, { matchKind: nextKind, target: parentDirOf(originalExe) });
        return;
      }
      if (rule.matchKind === 'PROCESS_DIR' && isAbsolutePath(rule.target)) return;
      const picked = await openDialog({ multiple: false, directory: true });
      if (!picked || Array.isArray(picked)) return;
      updateRule(rule.id, { matchKind: nextKind, target: picked.replace(/\//g, '\\').replace(/\\+$/, '') });
      return;
    }
    const procName = rule.processName || (originalExe ? baseNameOf(originalExe) : baseNameOf(rule.target));
    if (procName) {
      updateRule(rule.id, { matchKind: nextKind, target: procName, processName: procName });
    }
  };

  const authorizeTransparentIntercept = () => {
    useWorkspace.getState().open({
      name: 'confirm',
      text: t('appLockElevateConfirm'),
      confirm: async () => {
        try {
          // Elevate WITHOUT turning on global TUN mode: IceCore automatically engages
          // app-lock-only transparent interception while leaving unmatched apps direct.
          await desktop.restartElevated(false);
        } catch (err) {
          if (err !== 'The operation was cancelled') throw err;
        }
      },
    });
  };

  const enableTunFallbackMihomo = () => {
    void changeCore('tun', async () => {
      try {
        const nextStatus = await desktop.setTun(true);
        const state = useWorkspace.getState();
        if (state.data) state.setDesktop({ ...state.data.desktopSettings, tunEnabled: nextStatus.tunEnabled });
        await loadStatus();
        return nextStatus;
      } catch (error) {
        if (!isElevationError(error)) throw error;
        useWorkspace.getState().open({
          name: 'confirm',
          text: t('tunelevate'),
          confirm: async () => {
            try { await desktop.restartElevated(true); }
            catch (err) { if (err !== 'The operation was cancelled') throw err; }
          },
        });
        return useWorkspace.getState().runtime ?? runtime;
      }
    });
  };

  const handleSave = async () => {
    const res = await desktop.saveAppLocks(enabled, closeConnections, strictUnknown, rules, bypassLan);
    const state = useWorkspace.getState();
    state.setSnapshot(res.snapshot);
    const detailParts = [
      res.closedConnections > 0 ? t('appLockClosedConns', { count: res.closedConnections }) : '',
      (res.remainingConnections ?? 0) > 0 ? t('appLockRemainingConns', { count: res.remainingConnections }) : '',
    ].filter(Boolean);
    state.toast({
      level: (res.remainingConnections ?? 0) > 0 ? 'warning' : 'success',
      title: res.hotUpdated ? t('appLockHotUpdated') : t('saved'),
      detail: detailParts.length ? detailParts.join(' · ') : undefined,
    });
  };

  const proxyCount = rules.filter(r => r.enabled && r.action === 'PROXY').length;
  const directCount = rules.filter(r => r.enabled && r.action === 'DIRECT').length;
  const blockCount = rules.filter(r => r.enabled && r.action === 'BLOCK').length;
  const activeCount = proxyCount + directCount + blockCount;
  const hasInvalid = conflicts.size > 0 || rules.some(r => {
    const target = r.target.trim();
    if (!target) return true;
    if (r.matchKind === 'PROCESS_PATH') return !isAbsoluteExePath(target);
    if (r.matchKind === 'PROCESS_DIR') return !isAbsolutePath(target);
    return target.includes('\\') || target.includes('/');
  });
  const engine = enginePresentation(t, {
    engineMode: status?.engineMode ?? runtime.engineMode,
    mihomoCoreReady: status?.mihomoCoreReady ?? runtime.mihomoCoreReady,
    bridgeActive: status?.bridgeActive ?? (runtime.bridgeRole === 'icecore-applock-companion' && runtime.bridgeActive),
    bridgeRole: status?.bridgeRole ?? (runtime.bridgeRole === 'icecore-applock-companion' ? runtime.bridgeRole : undefined),
    bridgeReason: status?.bridgeReason ?? (runtime.bridgeRole === 'icecore-applock-companion' ? runtime.bridgeReason : undefined),
    bridgeVersion: status?.bridgeVersion ?? (runtime.bridgeRole === 'icecore-applock-companion' ? runtime.bridgeVersion : undefined),
  }, data.desktopSettings.coreEngineMode ?? (status?.engine === 'Mihomo' ? 'MIHOMO' : undefined));
  const isMihomo = engine.mode === 'MIHOMO';
  const isAdmin = status?.isAdmin ?? data.isAdmin;
  const wintunReady = status?.wintunReady ?? data.wintunReady;
  const canConfigureStrictUnknown = isMihomo || status?.supportsStrictUnknown !== false;
  const canConfigureChildProcess = isMihomo || status?.supportsChildProcess !== false;
  const hasSavedLocks = (data.desktopSettings.appLocksEnabled ?? true)
    && (data.desktopSettings.appLocks ?? []).some(r => r.enabled && r.target.trim());
  const rawCoverage = !status ? 'loading' : status.coverage;
  const coverage = rawCoverage === 'full_tun' && status?.appLockInterceptActive === false
    ? ((status.systemProxyMode === 'AUTO' || status.systemProxyMode === 'PAC') ? 'system_proxy_only' : 'manual_proxy_only')
    : (rawCoverage === 'standalone_transparent' || rawCoverage === 'transparent_bypass') && status?.appLockInterceptActive === false
      ? 'stopped'
      : rawCoverage;
  const isFullCoverage = coverage === 'standalone_transparent' || coverage === 'transparent_bypass' || coverage === 'full_tun';
  const needsSetup = coverage !== 'loading' && !isFullCoverage && (hasSavedLocks || coverage === 'needs_elevation');
  const windows = data.platform === 'windows';
  const canAuthorizeTransparent = needsSetup && !isAdmin && windows && wintunReady !== false && data.desktopSettings.tunAutoRoute !== false;
  const canEnableTun = needsSetup && isMihomo && (status?.proxyRunning ?? runtime.running)
    && !runtime.tunEnabled && isAdmin && windows && wintunReady !== false && data.desktopSettings.tunAutoRoute !== false;
  const setupHint = needsSetup && windows
    ? wintunReady === false ? 'tundll'
      : data.desktopSettings.tunAutoRoute === false ? 'appLockNeedsAutoRoute'
      : canAuthorizeTransparent && coverage !== 'needs_elevation' ? 'appLockCoverageNeedsElevation'
      : undefined
    : undefined;
  const usesMihomo = isMihomo || status?.engine === 'Mihomo';
  const guardActive = engine.bridge && (status?.bridgeRole ?? runtime.bridgeRole) === 'icecore-applock-companion';
  const provider = guardActive ? t('appLockProviderCompanion') : usesMihomo ? 'Mihomo' : t('appLockProviderNative');

  const coverageTitle = (() => {
    switch (coverage) {
      case 'loading': return t('appLockCoverageLoading');
      case 'standalone_transparent': return t('appLockCoverageStandalone');
      case 'transparent_bypass': return t('appLockCoverageTransparent');
      case 'full_tun': return t('appLockCoverageTun');
      case 'needs_elevation': return t(canAuthorizeTransparent ? 'appLockCoverageNeedsElevation'
        : setupHint ?? 'appLockCoverageStopped');
      case 'system_proxy_only': return t('appLockCoverageSysProxy');
      case 'manual_proxy_only': return t('appLockCoverageManual');
      default: return t('appLockCoverageStopped');
    }
  })();

  return (
    <FormModal
      title={t('appLockTitle')}
      description={t('appLockDesc')}
      onClose={onClose}
      onSave={handleSave}
      disabled={hasInvalid}
      className="app-lock-modal"
    >
      <div className={'app-lock-banner is-' + coverage}>
        <div className="app-lock-banner-main">
          {isFullCoverage ? <ShieldCheck size={16} /> : coverage === 'stopped' ? <Lock size={16} /> : <AlertTriangle size={16} />}
          <div className="app-lock-banner-copy" tabIndex={0}>
            <strong>{coverageTitle}</strong>
            <small>
              {t('appLockEngineLabel', { engine: provider })}
              {status?.diagnostics && (
                <>
                  {' · '}{t('appLockDiagProxy', { count: status.diagnostics.lockedProxyHits })}
                  {' · '}{t('appLockDiagDirect', { count: status.diagnostics.lockedDirectHits })}
                  {status.diagnostics.lockedProxyBlocked > 0 && (
                    <> · <span className="app-lock-blocked">{t('appLockDiagBlocked', { count: status.diagnostics.lockedProxyBlocked })}</span></>
                  )}
                  {(status.diagnostics.lookupAccessDenied > 0 || status.diagnostics.lookupAmbiguous > 0) && (
                    <> · {t('appLockDiagLookupWarn', { count: status.diagnostics.lookupAccessDenied + status.diagnostics.lookupAmbiguous })}</>
                  )}
                </>
              )}
            </small>
            {isFullCoverage && (!usesMihomo || guardActive) && <small>{t('appLockProviderCapabilities')}</small>}
            {setupHint && coverage !== 'needs_elevation' && <small>{t(setupHint)}</small>}
            {engine.bridge && <div className="app-lock-bridge">
              <span className="engine-bridge-badge"><GitMerge size={12} aria-hidden="true" />{engine.bridge.label}</span>
              {engine.bridge.reason && <small>{engine.bridge.reason}</small>}
            </div>}
          </div>
        </div>
        <div className="app-lock-banner-actions">
          {canAuthorizeTransparent && (
            <Button variant="primary" onClick={authorizeTransparentIntercept}>
              <Zap size={13} />{t('appLockEnableTransparent')}
            </Button>
          )}
          {canEnableTun && (
            <Button variant="primary" onClick={enableTunFallbackMihomo}>
              <Zap size={13} />{t('appLockEnableTun')}
            </Button>
          )}
          <IconButton label={t('refresh')} onClick={() => { void loadStatus(); void attempt(loadApps, false); }}>
            <RefreshCcw size={14} className={loadingApps ? 'spinning' : undefined} />
          </IconButton>
        </div>
      </div>

      {/* Master Controls */}
      <div className="app-lock-controls">
        <ToggleField label={t('appLockMasterEnable')} checked={enabled} onChange={setEnabled} />
        <ToggleField label={t('appLockCloseOnSave')} checked={closeConnections} onChange={setCloseConnections} />
        <div className="app-lock-toggle-wrap" title={t('appLockBypassLanHint')}>
          <ToggleField label={t('appLockBypassLan')} checked={bypassLan} onChange={setBypassLan} />
        </div>
        <div className="app-lock-toggle-wrap" title={t(canConfigureStrictUnknown ? 'appLockStrictUnknownHint' : 'appLockCapabilityUnavailable')}>
          <ToggleField
            label={t('appLockStrictUnknown')}
            checked={strictUnknown}
            disabled={!canConfigureStrictUnknown}
            onChange={setStrictUnknown}
          />
        </div>
      </div>

      {conflicts.size > 0 && (
        <div className="app-lock-conflict-warn" role="alert">
          <ShieldAlert size={14} />
          <span>{t('appLockConflictError')}</span>
        </div>
      )}

      {/* Split Workspace */}
      <div className="app-lock-workspace">
        {/* Left: Locked Rules with inline node selection */}
        <section className="app-lock-pane" aria-label={t('appLockRules')}>
          <header className="app-lock-pane-head">
            <h3>{t('appLockRules')} <span className="muted">{activeCount}/{rules.length}</span></h3>
            <div className="segmented app-lock-filter">
              <button type="button" aria-pressed={ruleFilter === 'ALL'} onClick={() => setRuleFilter('ALL')}>{t('appLockFilterAll')} <span>{rules.length}</span></button>
              <button type="button" aria-pressed={ruleFilter === 'PROXY'} onClick={() => setRuleFilter('PROXY')}>{t('appLockProxyOnly')} <span>{proxyCount}</span></button>
              <button type="button" aria-pressed={ruleFilter === 'DIRECT'} onClick={() => setRuleFilter('DIRECT')}>{t('appLockDirectOnly')} <span>{directCount}</span></button>
              <button type="button" aria-pressed={ruleFilter === 'BLOCK'} onClick={() => setRuleFilter('BLOCK')}>{t('appLockBlockOnly')} <span>{blockCount}</span></button>
            </div>
          </header>

          <div className="app-lock-list">
            {!filteredRules.length && (
              <div className="app-lock-empty">
                <Lock size={22} />
                <p>{t('appLockEmpty')}</p>
                <small>{t('appLockEmptyHint')}</small>
              </div>
            )}
            {filteredRules.map(rule => {
              const iconUrl = rule.matchKind === 'PROCESS_PATH' ? icons[rule.target.toLowerCase()] : undefined;
              const isConflict = rule.enabled && conflicts.has(normalizeKey(rule.matchKind, rule.target));
              const expanded = expandedRuleId === rule.id;
              return (
                <div
                  key={rule.id}
                  className={'app-lock-card' + (rule.enabled ? '' : ' is-disabled') + (isConflict ? ' is-conflict' : '')}
                >
                  <div className="app-lock-card-top">
                    <input
                      type="checkbox"
                      aria-label={t('enabled') + ' · ' + rule.name}
                      checked={rule.enabled}
                      onChange={e => updateRule(rule.id, { enabled: e.target.checked })}
                    />
                    <span className="app-lock-icon">
                      {iconUrl ? (
                        <img src={iconUrl} alt="" width={24} height={24} />
                      ) : rule.matchKind === 'PROCESS_DIR' ? (
                        <FolderOpen size={18} />
                      ) : (
                        <AppWindow size={18} />
                      )}
                    </span>
                    <button
                      type="button"
                      className="app-lock-card-info"
                      onClick={() => setExpandedRuleId(expanded ? undefined : rule.id)}
                      title={rule.target}
                    >
                      <strong>{rule.name}</strong>
                      <small>
                        <span className="app-lock-kind-tag">{t(rule.matchKind === 'PROCESS_PATH' ? 'appLockKindPath' : rule.matchKind === 'PROCESS_DIR' ? 'appLockKindDir' : 'appLockKindName')}</span>
                        {rule.includeChildren && <span className="app-lock-kind-tag">{t('appLockChildrenTag')}</span>}
                        <span className="app-lock-path-text">{rule.target}</span>
                      </small>
                    </button>
                    <div className="app-lock-action-switch" role="group" aria-label={t('action')}>
                      <button
                        type="button"
                        className="is-proxy"
                        aria-pressed={rule.action === 'PROXY'}
                        onClick={() => updateRule(rule.id, { action: 'PROXY' })}
                      >
                        <Globe size={12} />{t('proxy')}
                      </button>
                      <button
                        type="button"
                        className="is-direct"
                        aria-pressed={rule.action === 'DIRECT'}
                        onClick={() => updateRule(rule.id, { action: 'DIRECT' })}
                      >
                        <Split size={12} />{t('direct')}
                      </button>
                      <button
                        type="button"
                        className="is-block"
                        aria-pressed={rule.action === 'BLOCK'}
                        onClick={() => updateRule(rule.id, { action: 'BLOCK' })}
                      >
                        <Ban size={12} />{t('block')}
                      </button>
                    </div>
                    <IconButton
                      label={t('appLockTrackRelated') + ' · ' + rule.name}
                      aria-expanded={trackingRuleId === rule.id}
                      onClick={() => setTrackingRuleId(trackingRuleId === rule.id ? undefined : rule.id)}
                    >
                      <Radar size={13} />
                    </IconButton>
                    <IconButton
                      label={t('appLockMatchScope') + ' · ' + rule.name}
                      aria-expanded={expanded}
                      onClick={() => setExpandedRuleId(expanded ? undefined : rule.id)}
                    >
                      <SlidersHorizontal size={13} />
                    </IconButton>
                    <IconButton label={t('delete')} onClick={() => setRules(curr => curr.filter(r => r.id !== rule.id))}>
                      <Trash2 size={14} />
                    </IconButton>
                  </div>

                  <div className="app-lock-child-toggle" title={t(canConfigureChildProcess ? 'appLockChildrenHint' : 'appLockCapabilityUnavailable')}>
                    {t('trackChildren')}
                    <IceSwitch label={t('trackChildren') + ' · ' + rule.name} checked={rule.includeChildren}
                      disabled={!canConfigureChildProcess} onChange={includeChildren => updateRule(rule.id, { includeChildren })} />
                  </div>

                  {/* Direct inline Node / Group picker right on every PROXY rule card */}
                  {rule.action === 'PROXY' && (
                    <div className="app-lock-card-target">
                      <span className="app-lock-target-label">
                        <Server size={12} aria-hidden="true" />
                        {t('appLockOutboundLabel')}
                      </span>
                      <TargetField
                        compact
                        label={t('appLockProxyTarget') + ' · ' + rule.name}
                        value={rule.outboundTargetId ?? ''}
                        onChange={val => updateRule(rule.id, { outboundTargetId: val || null })}
                        catalog={targets}
                        emptyLabel={t('appLockFollowActiveNode')}
                        missingLabel={t('missingOutbound')}
                      />
                    </div>
                  )}

                  {trackingRuleId === rule.id && (
                    <RelatedPanel key={JSON.stringify([rule.id, rule.matchKind, rule.target])}
                      rule={rule} locked={item => ruleMap.has(normalizeKey('PROCESS_PATH', item.path))}
                      add={items => addRelated(rule, items)} />
                  )}

                  {expanded && (
                    <div className="app-lock-card-detail">
                      <SelectField
                        label={t('appLockMatchScope')}
                        value={rule.matchKind}
                        onChange={val => { void switchRuleMatchKind(rule, val); }}
                        options={[
                          ['PROCESS_PATH', t('appLockKindPath')],
                          ['PROCESS_DIR', t('appLockKindDir')],
                          ['PROCESS_NAME', t('appLockKindName')],
                        ]}
                      />
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>

        {/* Right: Local Software Picker */}
        <section className="app-lock-pane" aria-label={t('appLockPickSoftware')}>
          <header className="app-lock-pane-head">
            <h3>{t('appLockPickSoftware')}</h3>
            <div className="segmented app-lock-filter">
              <button type="button" aria-pressed={pickerTab === 'running'} onClick={() => setPickerTab('running')}>
                {t('appLockRunning')} <span>{(apps ?? []).filter(a => a.running).length}</span>
              </button>
              <button type="button" aria-pressed={pickerTab === 'installed'} onClick={() => setPickerTab('installed')}>
                {t('appLockInstalled')} <span>{(apps ?? []).filter(a => !a.running || a.source === 'installed').length}</span>
              </button>
            </div>
          </header>

          <div className="app-lock-picker-tools">
            <label className="searchbox">
              <Search size={14} aria-hidden="true" />
              <input
                type="search"
                aria-label={t('searchApps')}
                placeholder={t('searchApps')}
                value={search}
                onChange={e => setSearch(e.target.value)}
              />
              {search && <IconButton label={t('clearSearch')} onClick={() => setSearch('')}>×</IconButton>}
            </label>
            <div className="app-lock-default-target">
              <span className="app-lock-target-label">
                <Server size={12} aria-hidden="true" />
                {t('appLockQuickTarget')}
              </span>
              <TargetField
                compact
                label={t('appLockQuickTarget')}
                value={pickTarget}
                onChange={setPickTarget}
                catalog={targets}
                emptyLabel={t('appLockFollowActiveNode')}
                missingLabel={t('missingOutbound')}
              />
            </div>
            <div className="app-lock-browse-row">
              <Button variant="ghost" onClick={() => void browseExecutable('PROXY')}>
                <Plus size={13} />{t('appLockBrowseExe')}
              </Button>
              <Button variant="ghost" onClick={() => void browseFolder('DIRECT')}>
                <FolderOpen size={13} />{t('appLockBrowseDir')}
              </Button>
            </div>
          </div>

          <div className="app-lock-list">
            {!apps && loadingApps && <p className="app-lock-loading muted">{t('working')}</p>}
            {apps && !discoveredApps.length && <p className="app-lock-loading muted">{t('appLockNoApps')}</p>}
            {discoveredApps.map(app => {
              const existing = ruleMap.get(normalizeKey('PROCESS_PATH', app.path));
              return (
                <div key={app.path} className={'app-lock-app-row' + (existing ? ' is-locked' : '')}>
                  <span className="app-lock-icon">
                    {app.iconDataUrl ? <img src={app.iconDataUrl} alt="" width={22} height={22} /> : <AppWindow size={17} />}
                    {app.running && <i className="app-lock-running-dot" title={t('appLockRunning')} />}
                  </span>
                  <div className="app-lock-app-info" title={app.path}>
                    <strong>{app.name}</strong>
                    <small>{app.processName}</small>
                  </div>
                  <div className="app-lock-quick-btns">
                    <button
                      type="button"
                      className={'app-lock-pick-btn is-proxy' + (existing?.action === 'PROXY' ? ' is-active' : '')}
                      onClick={() => addOrUpdateApp(app, 'PROXY', 'PROCESS_PATH')}
                      title={pickTarget ? (targets.entries.get(pickTarget)?.name ?? t('appLockProxyOnly')) : t('appLockProxyOnly')}
                    >
                      {t('proxy')}
                    </button>
                    <button
                      type="button"
                      className={'app-lock-pick-btn is-direct' + (existing?.action === 'DIRECT' ? ' is-active' : '')}
                      onClick={() => addOrUpdateApp(app, 'DIRECT', 'PROCESS_PATH')}
                      title={t('appLockDirectOnly')}
                    >
                      {t('direct')}
                    </button>
                    <button
                      type="button"
                      className={'app-lock-pick-btn is-block' + (existing?.action === 'BLOCK' ? ' is-active' : '')}
                      onClick={() => addOrUpdateApp(app, 'BLOCK', 'PROCESS_PATH')}
                      title={t('appLockBlockOnly')}
                    >
                      {t('block')}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>

          <footer className="app-lock-manual-row">
            <input
              type="text"
              value={manualName}
              onChange={e => setManualName(e.target.value)}
              placeholder={t('appLockManualPlaceholder')}
              onKeyDown={e => {
                if (e.key === 'Enter' && manualName.trim()) {
                  e.preventDefault();
                  addManualProcessName('PROXY');
                }
              }}
            />
            <Button variant="ghost" disabled={!manualName.trim()} onClick={() => addManualProcessName('PROXY')}>
              + {t('proxy')}
            </Button>
            <Button variant="ghost" disabled={!manualName.trim()} onClick={() => addManualProcessName('DIRECT')}>
              + {t('direct')}
            </Button>
            <Button variant="ghost" disabled={!manualName.trim()} onClick={() => addManualProcessName('BLOCK')}>
              + {t('block')}
            </Button>
          </footer>
        </section>
      </div>
    </FormModal>
  );
}

function choiceKey(item: RelatedProcess) {
  return item.relation + ':' + normalizeKey('PROCESS_PATH', item.path);
}

function RelatedPanel({ rule, locked, add }: {
  rule: AppLockRule;
  locked: (item: RelatedProcess) => boolean;
  add: (items: RelatedProcess[]) => void;
}) {
  const { t } = useTranslation();
  const [auto, setAuto] = useState(false);
  const [related, setRelated] = useState<RelatedProcess[]>([]);
  const [choices, setChoices] = useState<Record<string, boolean>>({});
  const [isLoading, setLoading] = useState(false);
  const refreshRef = useRef<() => void>(() => {});
  const { target, matchKind } = rule;

  useEffect(() => {
    let alive = true;
    let pending = false;
    let generation = 0;
    const refresh = async () => {
      if (!alive || pending || document.hidden || !target.trim()) return;
      pending = true;
      setLoading(true);
      const request = generation;
      try {
        const list = await attempt(() => desktop.listRelatedProcesses(target, matchKind), false);
        if (alive && !document.hidden && generation === request && list) setRelated(list);
      } finally {
        pending = false;
        if (alive) setLoading(false);
      }
    };
    const visibility = () => {
      if (document.hidden) generation++;
    };
    document.addEventListener('visibilitychange', visibility);
    refreshRef.current = refresh;
    void refresh();
    return () => {
      alive = false;
      document.removeEventListener('visibilitychange', visibility);
    };
  }, [target, matchKind]);

  useEffect(() => {
    if (!auto) return;
    let timer: number | undefined;
    const schedule = () => {
      window.clearInterval(timer);
      if (!document.hidden) timer = window.setInterval(() => refreshRef.current(), 3000);
    };
    schedule();
    document.addEventListener('visibilitychange', schedule);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', schedule);
    };
  }, [auto]);

  const selected = (item: RelatedProcess) => choices[choiceKey(item)] ?? (item.relation === 'child' || item.relation === 'same_dir');
  const chosen = related.filter(item => !locked(item) && selected(item));
  const refresh = () => refreshRef.current();
  return (
    <div className="app-lock-related-panel">
      <div className="app-lock-related-head">
        <strong><Radar size={12} aria-hidden="true" />{t('appLockTrackRelated')}</strong>
        <div className="app-lock-related-actions">
          <span>{t('trackAuto')}</span>
          <IceSwitch label={t('trackAuto')} checked={auto} onChange={setAuto} />
          <IconButton label={t('refresh')} disabled={isLoading} onClick={refresh}>
            <RefreshCcw size={12} className={isLoading ? 'spinning' : undefined} />
          </IconButton>
        </div>
      </div>
      {isLoading && !related.length ? (
        <small className="muted">{t('appLockTrackLoading')}</small>
      ) : !related.length ? (
        <small className="muted">{t('appLockTrackEmpty')}</small>
      ) : (
        <div className="app-lock-related-list">
          {related.map(item => {
            const already = locked(item);
            const relLabel = item.relation === 'child'
              ? t('appLockRelChild')
              : item.relation === 'ipc'
                ? t('appLockRelIpc')
                : t('appLockRelSameDir');
            return (
              <div key={item.path} className="app-lock-related-row">
                <input type="checkbox" aria-label={item.name + ' · ' + item.path}
                  disabled={already} checked={!already && selected(item)}
                  onChange={event => setChoices({ ...choices, [choiceKey(item)]: event.target.checked })} />
                <span className="app-lock-icon">
                  {item.iconDataUrl ? <img src={item.iconDataUrl} alt="" width={18} height={18} /> : <AppWindow size={15} />}
                </span>
                <div className="app-lock-related-info" title={item.path}>
                  <strong>{item.name}</strong>
                  <small>
                    <span className={'app-lock-rel-tag is-' + item.relation}>{relLabel}</span>
                    <span>{item.processName} · PID {item.pid}</span>
                  </small>
                  {item.relation === 'ipc' && <span className="app-lock-shared">{t('trackShared')}</span>}
                </div>
                {already ? (
                  <span className="app-lock-kind-tag">{t('appLockTrackAlreadyLocked')}</span>
                ) : (
                  <Button variant="ghost" onClick={() => add([item])}>
                    <Plus size={12} />{t(rule.action === 'PROXY' ? 'proxy' : rule.action === 'BLOCK' ? 'block' : 'direct')}
                  </Button>
                )}
              </div>
            );
          })}
        </div>
      )}
      <div className="app-lock-related-footer">
        <Button disabled={!chosen.length} onClick={() => add(chosen)}>
          <Plus size={12} />{t('trackAdd', { count: chosen.length })}
        </Button>
      </div>
    </div>
  );
}

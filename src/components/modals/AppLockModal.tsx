import { open as openDialog } from '@tauri-apps/plugin-dialog';
import {
  AlertTriangle,
  AppWindow,
  Ban,
  FolderOpen,
  Globe,
  Lock,
  Plus,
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
import { useCallback, useDeferredValue, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { changeCore } from '../../lib/workspaceActions';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { AppLockStatus, Bootstrap, LocalApp } from '../../types/ipc';
import type { AppLockAction, AppLockMatchKind, AppLockRule } from '../../types/models';
import { Button, IconButton } from '../ui';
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
        if (error !== 'TunNeedsElevation') throw error;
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
    const res = await desktop.saveAppLocks(enabled, closeConnections, strictUnknown, rules);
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
  const isMihomo = status ? status.engine === 'Mihomo' : data.desktopSettings.coreEngineMode === 'MIHOMO';
  const isAdmin = status?.isAdmin ?? data.isAdmin;
  const supportsStrictUnknown = status?.supportsStrictUnknown ?? !isMihomo;
  const supportsChildProcess = status?.supportsChildProcess ?? !isMihomo;
  const coverage = status?.coverage ?? (
    runtime.appLockStandalone
      ? 'standalone_transparent'
      : runtime.running
        ? (runtime.tunEnabled ? 'full_tun' : runtime.appLockInterceptActive ? 'transparent_bypass' : 'system_proxy_only')
        : 'stopped'
  );
  const isFullCoverage = coverage === 'standalone_transparent' || coverage === 'transparent_bypass' || coverage === 'full_tun';
  const canAuthorizeTransparent = !isMihomo && !isAdmin && !isFullCoverage && data.platform === 'windows';

  const coverageTitle = (() => {
    switch (coverage) {
      case 'standalone_transparent': return t('appLockCoverageStandalone');
      case 'transparent_bypass': return t('appLockCoverageTransparent');
      case 'full_tun': return t('appLockCoverageTun');
      case 'needs_elevation': return t('appLockCoverageNeedsElevation');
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
      {/* Decoupled Coverage & Runtime Diagnostics Banner */}
      <div className={'app-lock-banner is-' + coverage}>
        <div className="app-lock-banner-main">
          {isFullCoverage ? <ShieldCheck size={16} /> : coverage === 'stopped' ? <Lock size={16} /> : <AlertTriangle size={16} />}
          <div>
            <strong>{coverageTitle}</strong>
            <small>
              {t('appLockEngineLabel', { engine: status?.engine ?? (isMihomo ? 'Mihomo' : 'IceCore') })}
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
          </div>
        </div>
        <div className="app-lock-banner-actions">
          {canAuthorizeTransparent && (
            <Button variant="primary" onClick={authorizeTransparentIntercept}>
              <Zap size={13} />{t('appLockEnableTransparent')}
            </Button>
          )}
          {isMihomo && runtime.running && !isFullCoverage && (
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
        <div className="app-lock-toggle-wrap" title={supportsStrictUnknown ? t('appLockStrictUnknownHint') : t('appLockStrictMihomoHint')}>
          <ToggleField
            label={t('appLockStrictUnknown')}
            checked={supportsStrictUnknown ? strictUnknown : false}
            disabled={!supportsStrictUnknown}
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
                      <div className="app-lock-children-field">
                        <ToggleField
                          label={t('appLockIncludeChildren')}
                          checked={rule.includeChildren}
                          disabled={!supportsChildProcess}
                          onChange={includeChildren => updateRule(rule.id, { includeChildren })}
                        />
                        <small className="muted">{supportsChildProcess ? t('appLockChildrenHint') : t('appLockChildrenMihomoHint')}</small>
                      </div>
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

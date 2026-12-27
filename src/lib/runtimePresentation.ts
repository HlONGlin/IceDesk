import type { TFunction } from 'i18next';
import type { RuntimeStatus } from '../types/ipc';
import { normalizeEngineMode } from '../types/models';

type EngineStatus = Partial<Pick<RuntimeStatus, 'running' | 'engineMode' | 'activeEngine' | 'mihomoCoreReady' | 'bridgeActive' | 'bridgeRole' | 'bridgeReason' | 'bridgeVersion' | 'coreVersion' | 'appLockStandalone' | 'appLockInterceptActive'>> & {
  engineName?: string;
};

const engineNames = { RUST: 'IceCore', HYBRID: 'Hybrid', MIHOMO: 'Mihomo' };
const bridgeKeys = {
  'mihomo-outbound-bridge': 'bridgeMihomoOutbound',
  'icecore-applock-companion': 'bridgeIceCoreAppLock',
  'hybrid-compat-pool': 'bridgeHybridPool',
} as const;

export function enginePresentation(t: TFunction, status?: EngineStatus, configuredMode?: string) {
  const mode = normalizeEngineMode(status?.engineMode ?? configuredMode);
  const version = status?.running === false && !status.appLockStandalone
    ? undefined
    : status?.coreVersion?.trim() || undefined;
  const legacyEngine = version?.match(/^(IceCore|Mihomo)\b/i)?.[0]
    ?? (version && /^v?\d+\.\d+/i.test(version) ? 'Mihomo' : undefined);
  const name = status?.activeEngine?.trim()
    || (status?.appLockStandalone ? 'IceCore' : undefined)
    || status?.engineName?.trim()
    || (status?.engineMode == null ? legacyEngine : undefined)
    || engineNames[mode];
  const label = name.toLowerCase() === 'hybrid' ? t('engineHybrid')
    : name.toLowerCase() === 'icecore' ? 'IceCore'
    : name.toLowerCase() === 'mihomo' ? 'Mihomo' : name;
  const bridgeVersion = status?.bridgeActive === true
    ? status?.bridgeVersion?.trim() || undefined
    : undefined;
  const bridge = status?.bridgeActive === true ? {
    label: status.bridgeRole && Object.hasOwn(bridgeKeys, status.bridgeRole)
      ? t(bridgeKeys[status.bridgeRole as keyof typeof bridgeKeys])
      : status.bridgeRole || t('bridgeActive'),
    version: bridgeVersion,
    reason: status.bridgeReason?.trim() || undefined,
  } : undefined;
  const detail = [label, version, bridge?.label, bridge?.version, bridge?.reason].filter(Boolean).join(' · ');
  return { mode, label, version, bridge, detail };
}

export function runtimePresentation(runtime: RuntimeStatus) {
  const mode = runtime.appLockStandalone ? 'standalone' : runtime.running ? 'running' : 'stopped';
  // The backend reports actual interception, including transparent bypass without global TUN.
  const coverage = mode === 'stopped' ? 'inactive'
    : runtime.appLockInterceptActive ? (mode === 'standalone' ? 'standalone' : 'full')
    : mode === 'running' && runtime.appLockActive ? 'partial' : 'inactive';
  const coverageKeys = {
    inactive: 'lockInactive', partial: 'lockPartial', standalone: 'lockStandalone', full: 'lockFull',
  } as const;
  const standaloneDegraded = mode === 'standalone' && runtime.appLockInterceptActive === false;
  return {
    mode, coverage, coverageKey: coverageKeys[coverage],
    standaloneDegraded,
    modeKey: mode === 'standalone'
      ? (standaloneDegraded ? 'lockInactive' as const : 'standaloneRunning' as const)
      : mode,
    active: mode !== 'stopped' && !standaloneDegraded,
  };
}

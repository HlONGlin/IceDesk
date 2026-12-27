import { expect, it } from 'vitest';
import i18n from '../i18n';
import { enginePresentation, runtimePresentation } from './runtimePresentation';
import type { RuntimeStatus } from '../types/ipc';
import { normalizeEngineMode } from '../types/models';

it.each([
  [{ running: false }, 'stopped', 'inactive'],
  [{ running: true, appLockActive: false }, 'running', 'inactive'],
  [{ running: true, appLockActive: true, tunEnabled: true, appLockInterceptActive: false }, 'running', 'partial'],
  [{ running: true, appLockInterceptActive: true, tunEnabled: false }, 'running', 'full'],
  [{ running: false, appLockStandalone: true, appLockInterceptActive: true }, 'standalone', 'standalone'],
] as const)('presents %o consistently', (status, mode, coverage) => {
  expect(runtimePresentation(status as RuntimeStatus)).toMatchObject({ mode, coverage });
});

it.each([
  [undefined, 'RUST'], [null, 'RUST'], ['', 'RUST'], ['FUTURE', 'RUST'],
  ['NATIVE', 'RUST'], ['AUTO', 'HYBRID'], ['RUST', 'RUST'], ['HYBRID', 'HYBRID'], ['MIHOMO', 'MIHOMO'],
])('normalizes the saved engine mode %s to %s', (value, mode) => {
  expect(normalizeEngineMode(value)).toBe(mode);
});

const t = i18n.getFixedT('en');

it.each([
  ['RUST', 'IceCore', 'mihomo-outbound-bridge', 'bridgeMihomoOutbound'],
  ['HYBRID', 'Hybrid', 'hybrid-compat-pool', 'bridgeHybridPool'],
  ['MIHOMO', 'Mihomo', 'icecore-applock-companion', 'bridgeIceCoreAppLock'],
] as const)('presents %s telemetry with an active bridge', (engineMode, name, bridgeRole, bridgeKey) => {
  const status = { engineMode, activeEngine: name, coreVersion: 'v2.1', bridgeActive: true, bridgeRole, bridgeReason: 'Active profile' };
  expect(enginePresentation(t, status)).toEqual({
    mode: engineMode, label: name, version: 'v2.1',
    bridge: { label: t(bridgeKey), reason: 'Active profile' },
    detail: [name, 'v2.1', t(bridgeKey), 'Active profile'].join(' · '),
  });
  expect(enginePresentation(t, { ...status, bridgeActive: false }).detail).not.toContain('Active profile');
});

it('prefers reported engines and supports legacy and future payloads', () => {
  expect(enginePresentation(t, { engineMode: 'HYBRID', activeEngine: 'Mihomo' }).label).toBe('Mihomo');
  expect(enginePresentation(t, { coreVersion: 'v1.19.34' }).label).toBe('Mihomo');
  expect(enginePresentation(t, { appLockStandalone: true, coreVersion: 'v1.19.34' }).label).toBe('IceCore');
  expect(enginePresentation(t, { engineName: 'Hybrid' }).label).toBe('Hybrid');
  expect(enginePresentation(t, { activeEngine: 'Future', bridgeActive: true, bridgeRole: 'future-role' })).toMatchObject({
    label: 'Future', bridge: { label: 'future-role' },
  });
  expect(enginePresentation(t, { bridgeActive: true }).bridge?.label).toBe(t('bridgeActive'));
});

it('suppresses a cached version when stopped and shows it for standalone App Lock', () => {
  const stopped = { running: false, coreVersion: 'IceCore 1.0', engineMode: 'MIHOMO' } as const;
  expect(enginePresentation(t, stopped)).toMatchObject({ label: 'Mihomo', version: undefined, detail: 'Mihomo' });
  expect(enginePresentation(t, { ...stopped, appLockStandalone: true }).version).toBe('IceCore 1.0');
});

it('includes bridgeVersion only when the bridge is active and flags degraded standalone App Lock', () => {
  const active = enginePresentation(t, {
    engineMode: 'RUST', activeEngine: 'IceCore', coreVersion: 'IceCore 0.2.0',
    bridgeActive: true, bridgeRole: 'mihomo-outbound-bridge', bridgeVersion: 'v1.19.34', bridgeReason: 'Raw YAML',
  });
  expect(active.bridge).toEqual({ label: t('bridgeMihomoOutbound'), version: 'v1.19.34', reason: 'Raw YAML' });
  expect(active.detail).toBe(['IceCore', 'IceCore 0.2.0', t('bridgeMihomoOutbound'), 'v1.19.34', 'Raw YAML'].join(' · '));

  const inactive = enginePresentation(t, {
    engineMode: 'RUST', activeEngine: 'IceCore', coreVersion: 'IceCore 0.2.0',
    bridgeActive: false, bridgeRole: 'mihomo-outbound-bridge', bridgeVersion: 'v1.19.34',
  });
  expect(inactive.bridge).toBeUndefined();
  expect(inactive.detail).not.toContain('v1.19.34');

  expect(runtimePresentation({ running: false, appLockStandalone: true, appLockInterceptActive: false } as RuntimeStatus))
    .toMatchObject({ mode: 'standalone', coverage: 'inactive', standaloneDegraded: true, active: false, modeKey: 'lockInactive' });
});

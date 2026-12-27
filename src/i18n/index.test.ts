import { afterEach, expect, it } from 'vitest';
import i18n, { errorMessage, isElevationError } from './index';

afterEach(async () => {
  await i18n.changeLanguage('zh-CN');
});

it.each(['zh-CN', 'zh-TW', 'en'])('maps generic elevation errors to the generic administrator prompt in %s', async language => {
  await i18n.changeLanguage(language);
  expect(errorMessage('NeedElevation', i18n.t)).toBe(i18n.t('permissionRequired'));
  expect(errorMessage('NeedElevation', i18n.t)).not.toBe(i18n.t('tunPermissionRequired'));
});

it('keeps the legacy TUN elevation error specific to TUN', async () => {
  await i18n.changeLanguage('en');
  expect(errorMessage('TunNeedsElevation', i18n.t)).toBe(i18n.t('tunPermissionRequired'));
  expect(errorMessage('TunNeedsElevation', i18n.t)).not.toBe(i18n.t('permissionRequired'));
});

it('recognizes both elevation errors for restart guidance', () => {
  expect(isElevationError('NeedElevation')).toBe(true);
  expect(isElevationError('TunNeedsElevation')).toBe(true);
  expect(isElevationError('WintunMissing')).toBe(false);
});

it.each(['zh-CN', 'zh-TW', 'en'])('has local runtime and tracking messages in %s', language => {
  for (const key of [
    'standaloneRunning', 'lockInactive', 'lockPartial', 'lockStandalone', 'lockFull',
    'tunBusy', 'tunNoCore', 'tunNoNode', 'trackChildren', 'trackAuto', 'trackShared', 'trackAdd', 'lockNameWarning',
  ]) {
    expect(i18n.getResource(language, 'translation', key), key).toBeTruthy();
  }
});

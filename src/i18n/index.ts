import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import type { TFunction } from 'i18next';
import type { RoutingProfile } from '../types/models';
import en from './locales/en.json';
import zhCN from './locales/zh-CN.json';
import zhTW from './locales/zh-TW.json';

void i18n.use(initReactI18next).init({
  resources: { en: { translation: en }, 'zh-CN': { translation: zhCN }, 'zh-TW': { translation: zhTW } },
  lng: 'zh-CN', fallbackLng: 'en', interpolation: { escapeValue: false },
});
export default i18n;

export function isElevationError(error: unknown) {
  return error === 'NeedElevation' || error === 'TunNeedsElevation';
}

export function errorMessage(message: string, t: TFunction) {
  if (message === 'NeedElevation') return t('permissionRequired');
  if (message === 'TunNeedsElevation') return t('tunPermissionRequired');
  if (message === 'TunApplyFailed') return t('tunApplyFailed');
  if (message.startsWith('TunApplyFailed:')) return `${t('tunApplyFailed')} ${message.slice('TunApplyFailed:'.length).trim()}`;
  if (message.startsWith('IceCore TUN:')) return `${t('iceCoreTunError')} ${message.slice('IceCore TUN:'.length).trim()}`;
  if (message.startsWith('IceCore:')) return `${t('iceCoreError')} ${message.slice('IceCore:'.length).trim()}`;
  if (message === 'TunStartupTimeout') return t('tunStartupTimeout');
  if (message === 'Mihomo did not start successfully') return t('coreStartFailed');
  if (message === 'The operation was cancelled') return t('operationCancelled');
  if (message === 'An architecture-matched Wintun DLL is required' || message === 'WintunMissing') return t('tundll');
  if (message === 'No Mihomo executable was found') return t('mihomoMissing');
  if (message === 'AutostartCancelled') return t('autostartCancelled');
  if (message === 'AutostartAccountMismatch') return t('autostartAccountMismatch');
  if (message === 'AutostartFailed') return t('autostartFailed');
  return message;
}

const stockRoutes: Record<string, readonly [string, string]> = {
  default: ['绕过大陆', 'routeBypassChina'],
  global: ['全局代理', 'routeGlobal'],
  direct: ['全局直连', 'routeDirect'],
  blocklist: ['黑名单模式', 'routeBlocklist'],
};

export function routeName(profile: RoutingProfile, t: TFunction) {
  const stock = profile.isBuiltin && stockRoutes[profile.id];
  return stock && profile.name === stock[0] ? t(stock[1]) : profile.name;
}

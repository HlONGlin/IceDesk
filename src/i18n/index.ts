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

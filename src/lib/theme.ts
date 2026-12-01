import type { AppSettings, NightMode, Theme } from '../types/models';

export const themeIds = ['LIGHT_BLUE', 'MINT_GREEN', 'SAKURA_PINK', 'PEACH_ORANGE', 'OBSIDIAN_BLACK'] as const;
export const themeNames: Record<Theme, string> = { LIGHT_BLUE: 'lightBlue', MINT_GREEN: 'mintGreen', SAKURA_PINK: 'sakuraPink', PEACH_ORANGE: 'peachOrange', OBSIDIAN_BLACK: 'obsidianBlack' };
export const nightModes: Record<NightMode, string> = { FOLLOW_SYSTEM: 'followSystem', ENABLED: 'dark', DISABLED: 'light', AUTO: 'nightAuto' };

export function getColorMode(theme: Theme, night: NightMode, systemDark: boolean, hour: number) {
  if (theme === 'OBSIDIAN_BLACK' || night === 'ENABLED') return 'dark';
  if (night === 'AUTO') return hour >= 22 || hour < 6 ? 'dark' : 'light';
  return night === 'FOLLOW_SYSTEM' && systemDark ? 'dark' : 'light';
}

export function watchTheme(settings: Pick<AppSettings, 'theme' | 'nightMode' | 'textSize' | 'language'>, syncNative?: (theme: 'light' | 'dark' | null) => void) {
  const query = matchMedia('(prefers-color-scheme: dark)');
  let timer: ReturnType<typeof setTimeout> | undefined;
  let nativeTheme: 'light' | 'dark' | null | undefined;
  const apply = () => {
    const now = new Date();
    const root = document.documentElement;
    root.dataset.theme = settings.theme.toLowerCase().replaceAll('_', '-');
    const mode = getColorMode(settings.theme, settings.nightMode, query.matches, now.getHours());
    root.dataset.mode = mode;
    root.dataset.text = settings.textSize.toLowerCase();
    root.lang = settings.language;
    const nextNativeTheme = settings.nightMode === 'FOLLOW_SYSTEM' && settings.theme !== 'OBSIDIAN_BLACK' ? null : mode;
    if (nativeTheme !== nextNativeTheme) {
      nativeTheme = nextNativeTheme;
      syncNative?.(nativeTheme);
    }
    clearTimeout(timer);
    if (settings.nightMode === 'AUTO') {
      const next = new Date(now);
      if (now.getHours() >= 22) { next.setDate(next.getDate() + 1); next.setHours(6, 0, 0, 0); }
      else next.setHours(now.getHours() < 6 ? 6 : 22, 0, 0, 0);
      timer = setTimeout(apply, next.getTime() - now.getTime());
    }
  };
  apply();
  query.addEventListener('change', apply);
  window.addEventListener('focus', apply);
  return () => { clearTimeout(timer); query.removeEventListener('change', apply); window.removeEventListener('focus', apply); };
}

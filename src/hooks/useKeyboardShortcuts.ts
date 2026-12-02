import { useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { desktop } from '../lib/tauri';
import { changeCore, clipboardImport, screenImport } from '../lib/workspaceActions';
import { attempt, useWorkspace } from '../stores/workspace';
import { activateProfile, cancelTest, profileActions } from '../components/profiles/profileActions';

export function keyboardAction(event: Pick<KeyboardEvent, 'key' | 'ctrlKey' | 'metaKey' | 'altKey'>, tableFocused: boolean) {
  if (event.altKey) return undefined;
  const ctrl = event.ctrlKey || event.metaKey;
  const key = event.key.toLowerCase();
  if (ctrl && key === 'v') return 'paste';
  if (ctrl && key === 's') return 'screen';
  if (ctrl && key === ',') return 'options';
  if (key === 'f5') return 'reload';
  if (!tableFocused) return undefined;
  if (ctrl) return ({ d: 'Ctrl+D', a: 'Ctrl+A', c: 'Ctrl+C', f: 'Ctrl+F', o: 'Ctrl+O', r: 'Ctrl+R', t: 'Ctrl+T', e: 'Ctrl+E' } as Record<string, string>)[key];
  return ({ enter: 'Enter', delete: 'Del', backspace: 'Del', t: 'T', u: 'U', d: 'D', b: 'B' } as Record<string, string>)[key];
}

export function useKeyboardShortcuts() {
  const { t } = useTranslation();
  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      const state = useWorkspace.getState();
      if (!state.data || state.modal || state.imports.length) return;
      const target = event.target as HTMLElement | null;
      if (target?.closest('input, textarea, select, [contenteditable="true"], [role="menu"], [role="dialog"]')) return;
      if (event.key === 'Escape' && state.test && !state.test.done) { event.preventDefault(); void cancelTest(); return; }
      const action = keyboardAction(event, Boolean(target?.closest('[data-profile-area]')));
      if (!action) return;
      event.preventDefault();
      if (action === 'paste') { void attempt(clipboardImport); return; }
      if (action === 'screen') { void attempt(screenImport); return; }
      if (action === 'options') { state.open({ name: 'options' }); return; }
      if (action === 'reload') { if (state.data.store.selectedId && state.runtime?.coreReady) void changeCore('reload', desktop.reload); return; }
      if (action === 'Enter') { if (!event.repeat) void activateProfile(state.selected[0]); return; }
      const list = profileActions(t, state.selected);
      const item = list.flatMap(item => item.children ?? [item]).find(item => item.shortcut === action);
      if (item && !item.disabled) item.run?.();
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [t]);
}

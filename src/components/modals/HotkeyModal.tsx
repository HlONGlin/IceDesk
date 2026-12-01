import { useState, type KeyboardEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { useWorkspace } from '../../stores/workspace';
import type { DesktopSettings, HotkeyAction } from '../../types/models';
import { Button } from '../ui';
import { FormModal } from './fields';

const actions: HotkeyAction[] = ['toggleProxy', 'toggleTun', 'cycleRouting', 'toggleWindow', 'reloadCore', 'clearProxy'];

function record(event: KeyboardEvent) {
  const { code, ctrlKey, altKey, shiftKey, metaKey } = event;
  if (!ctrlKey && !altKey && !metaKey && !shiftKey) return undefined;
  if (!/^(Key[A-Z]|Digit[0-9]|F([1-9]|1[0-9]|2[0-4])|Space|Arrow(Up|Down|Left|Right)|Home|End|PageUp|PageDown|Insert|Delete|Backquote|BracketLeft|BracketRight|Minus|Equal|Comma|Period|Slash|Backslash|Semicolon|Quote)$/.test(code)) return undefined;
  return [ctrlKey && 'Ctrl', altKey && 'Alt', shiftKey && 'Shift', metaKey && 'Super', code].filter(Boolean).join('+');
}

export default function HotkeyModal({ settings, onClose }: { settings: DesktopSettings; onClose: () => void }) {
  const { t } = useTranslation();
  const [keys, setKeys] = useState(settings.hotkeys);
  const [recording, setRecording] = useState<HotkeyAction>();
  const values = Object.values(keys).filter(Boolean).map(key => key.toLowerCase());
  const duplicate = new Set(values).size < values.length;
  return <FormModal title={t('hotkeys')} description={t('hotkeyHint')} onClose={onClose} disabled={duplicate || Boolean(recording)} onSave={async () => {
    const state = useWorkspace.getState();
    state.setSnapshot(await desktop.saveDesktop({ ...(state.data?.desktopSettings ?? settings), hotkeys: keys }));
  }}>
    <div className="settings-card shortcut-list">{actions.map(action => <div key={action} className="shortcut-row"><span>{t(action)}</span><Button aria-pressed={recording === action} onClick={() => setRecording(recording === action ? undefined : action)} onBlur={() => setRecording(current => current === action ? undefined : current)} onKeyDown={event => {
      if (recording !== action || event.key === 'Tab') return;
      event.preventDefault();
      event.stopPropagation();
      if (event.key === 'Escape') { setRecording(undefined); return; }
      const value = record(event);
      if (value) { setKeys(old => ({ ...old, [action]: value })); setRecording(undefined); }
    }}>{recording === action ? t('recordingHotkey') : keys[action] || t('recordHotkey')}</Button><Button disabled={!keys[action]} onClick={() => setKeys(old => Object.fromEntries(Object.entries(old).filter(([key]) => key !== action)))}>{t('clear')}</Button></div>)}</div>
    {duplicate && <p className="form-error" role="alert">{t('duplicateHotkeys')}</p>}
  </FormModal>;
}

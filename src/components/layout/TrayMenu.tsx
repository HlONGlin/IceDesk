import * as Dropdown from '@radix-ui/react-dropdown-menu';
import { invoke } from '@tauri-apps/api/core';
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow';
import { Check, ChevronDown, ChevronRight } from 'lucide-react';
import { Fragment, useEffect, useRef, useState, type KeyboardEvent } from 'react';
import { watchTheme } from '../../lib/theme';
import type { AppSettings } from '../../types/models';
import './tray-menu.css';

interface Entry {
  id: string;
  label: string;
  current: string | null;
  items: Entry[];
  enabled: boolean;
  checked: boolean | null;
}

interface MenuData extends Pick<AppSettings, 'theme' | 'nightMode' | 'textSize' | 'language'> {
  groups: Entry[][];
}

export default function TrayMenu() {
  const [data, setData] = useState<MenuData>();
  const [open, setOpen] = useState<string>();
  const menu = useRef<HTMLElement>(null);

  useEffect(() => {
    let mounted = true;
    let receivedUpdate = false;
    const windowHandle = getCurrentWebviewWindow();
    const subscription = windowHandle.listen<MenuData>('tray://menu', ({ payload }) => {
      receivedUpdate = true;
      if (mounted) setData(payload);
    });
    void subscription.then(() => invoke<MenuData>('tray_menu_state')).then(value => {
      if (mounted && !receivedUpdate) setData(value);
    }).catch(console.error);
    const focus = () => menu.current?.focus({ preventScroll: true });
    const blur = () => setOpen(undefined);
    window.addEventListener('focus', focus);
    window.addEventListener('blur', blur);
    const contextMenu = (event: MouseEvent) => event.preventDefault();
    window.addEventListener('contextmenu', contextMenu);
    return () => {
      mounted = false;
      void subscription.then(unlisten => unlisten()).catch(() => {});
      window.removeEventListener('focus', focus);
      window.removeEventListener('blur', blur);
      window.removeEventListener('contextmenu', contextMenu);
    };
  }, []);

  const { theme, nightMode, textSize, language } = data ?? {};
  useEffect(() => {
    if (!theme || !nightMode || !textSize || !language) return;
    return watchTheme({ theme, nightMode, textSize, language }, mode => {
      void getCurrentWebviewWindow().setTheme(mode).catch(() => {});
    });
  }, [theme, nightMode, textSize, language]);

  const execute = (id?: string) => {
    setOpen(undefined);
    void invoke('tray_menu_action', { id: id ?? null }).catch(console.error);
  };

  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    if (event.defaultPrevented) return;
    if (event.key === 'Escape') {
      if (open) setOpen(undefined);
      else execute();
      return;
    }
    if (open || !['ArrowUp', 'ArrowDown', 'Home', 'End'].includes(event.key)) return;
    const buttons = Array.from(menu.current?.querySelectorAll<HTMLButtonElement>('.tray-row:not(:disabled)') ?? []);
    const index = buttons.findIndex(button => button === event.target);
    const last = buttons.length - 1;
    const target = event.key === 'Home' ? 0 : event.key === 'End' ? last :
      event.key === 'ArrowDown' ? (index + 1) % buttons.length : index <= 0 ? last : index - 1;
    buttons[target]?.focus();
    event.preventDefault();
  };

  return <nav className="tray-menu" aria-label="IceDesk" ref={menu} tabIndex={-1} onKeyDown={onKeyDown}>
    {data?.groups.map(group => <Fragment key={group[0]?.id}>
      <div className="tray-group">
        {group.map(entry => entry.items.length ? <Dropdown.Root key={entry.id} modal={false}
          open={open === entry.id} onOpenChange={value => setOpen(value ? entry.id : undefined)}>
          <Dropdown.Trigger className={'tray-row' + (entry.current !== null ? ' tray-picker' : '')} disabled={!entry.enabled}>
            {entry.current !== null ? <>
              <span className="tray-picker-text"><span>{entry.label}</span><strong title={entry.current}>{entry.current}</strong></span>
              <ChevronDown size={15} aria-hidden="true" />
            </> : <><span className="tray-mark" aria-hidden="true" /><span>{entry.label}</span><ChevronRight size={14} aria-hidden="true" /></>}
          </Dropdown.Trigger>
          <Dropdown.Portal>
            <Dropdown.Content align="start" sideOffset={4} collisionPadding={8} className="tray-choices">
              <Dropdown.RadioGroup value={entry.items.find(item => item.checked)?.id}>
                {entry.items.map(item => entry.current !== null && item.checked !== null ?
                  <Dropdown.RadioItem key={item.id} value={item.id} className="tray-choice" disabled={!item.enabled} onSelect={() => execute(item.id)}>
                    <span className="tray-mark"><Dropdown.ItemIndicator><Check size={15} /></Dropdown.ItemIndicator></span>
                    <span title={item.label}>{item.label}</span>
                  </Dropdown.RadioItem> :
                  <Dropdown.Item key={item.id} className="tray-choice" disabled={!item.enabled} onSelect={() => execute(item.id)}>
                    <span className="tray-mark" aria-hidden="true">{item.checked && <Check size={15} />}</span>
                    <span title={item.label}>{item.label}</span>
                  </Dropdown.Item>)}
              </Dropdown.RadioGroup>
            </Dropdown.Content>
          </Dropdown.Portal>
        </Dropdown.Root> : <button key={entry.id} className="tray-row" type="button" disabled={!entry.enabled}
          aria-pressed={entry.checked ?? undefined} onClick={() => execute(entry.id)}>
          <span className="tray-mark" aria-hidden="true">{entry.checked && <Check size={15} />}</span>
          <span>{entry.label}</span>
        </button>)}
      </div>
    </Fragment>)}
  </nav>;
}

import * as Dropdown from '@radix-ui/react-dropdown-menu';
import { invoke } from '@tauri-apps/api/core';
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow';
import { Check, ChevronDown, ChevronRight } from 'lucide-react';
import { Fragment, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent } from 'react';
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

export interface MenuData extends Pick<AppSettings, 'theme' | 'nightMode' | 'textSize' | 'language'> {
  groups: Entry[][];
}

interface TrayMenuProps {
  initialStatePromise?: Promise<MenuData | undefined>;
}

export default function TrayMenu({ initialStatePromise }: TrayMenuProps) {
  const [data, setData] = useState<MenuData>();
  const [open, setOpen] = useState<string>();
  const menu = useRef<HTMLElement>(null);
  const inner = useRef<HTMLDivElement>(null);
  const lastReportedHeight = useRef<number>(0);

  useEffect(() => {
    let mounted = true;
    let receivedUpdate = false;
    const windowHandle = getCurrentWebviewWindow();
    const subscription = windowHandle.listen<MenuData>('tray://menu', ({ payload }) => {
      receivedUpdate = true;
      if (mounted) setData(payload);
    });
    const fetchInitial = initialStatePromise
      ? initialStatePromise.then(value => value ?? invoke<MenuData>('tray_menu_state'))
      : invoke<MenuData>('tray_menu_state');
    void fetchInitial.then(value => {
      if (mounted && !receivedUpdate) setData(value);
    }).catch(console.error);
    const focus = () => menu.current?.focus({ preventScroll: true });
    const blur = () => {
      setOpen(undefined);
      if (menu.current) menu.current.scrollTop = 0;
    };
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
  }, [initialStatePromise]);

  const { theme, nightMode, textSize, language } = data ?? {};
  useLayoutEffect(() => {
    if (!theme || !nightMode || !textSize || !language) return;
    return watchTheme({ theme, nightMode, textSize, language }, mode => {
      void getCurrentWebviewWindow().setTheme(mode).catch(() => {});
    });
  }, [theme, nightMode, textSize, language]);

  const groupShapeKey = data?.groups.map(group => `${group.length}`).join(',') ?? '';
  useLayoutEffect(() => {
    if (!data) return;
    let cancelled = false;
    const frame = requestAnimationFrame(() => {
      if (cancelled) return;
      const contentHeight = inner.current?.getBoundingClientRect().height ?? 0;
      const measured = contentHeight > 0 ? Math.ceil(contentHeight + 12) : undefined;
      if (measured && measured === lastReportedHeight.current) return;
      if (measured) lastReportedHeight.current = measured;
      void invoke('tray_menu_ready', { height: measured ?? null }).catch(() => {});
    });
    return () => {
      cancelled = true;
      cancelAnimationFrame(frame);
    };
  }, [data, textSize, groupShapeKey]);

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
    <div className="tray-menu-inner" ref={inner}>
      {data?.groups.map(group => {
        const hasPickers = group.some(entry => entry.current !== null);
        return <Fragment key={group[0]?.id}>
          <div className={'tray-group' + (hasPickers ? ' tray-group-pickers' : '')}>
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
        </Fragment>;
      })}
    </div>
  </nav>;
}

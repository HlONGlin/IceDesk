import * as Context from '@radix-ui/react-context-menu';
import * as Dialog from '@radix-ui/react-dialog';
import * as Dropdown from '@radix-ui/react-dropdown-menu';
import * as Switch from '@radix-ui/react-switch';
import { ChevronDown, ChevronRight, Check, X } from 'lucide-react';
import { useRef, type ButtonHTMLAttributes, type ComponentProps, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { themeIds, themeNames } from '../../lib/theme';
import type { Theme } from '../../types/models';

export function Button({ className = '', variant = 'default', ...props }: ComponentProps<'button'> & { variant?: 'default' | 'primary' | 'ghost' | 'danger' }) {
  return <button type="button" className={'button ' + variant + ' ' + className} {...props} />;
}

export function IconButton({ label, children, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { label: string }) {
  return <Button variant="ghost" className="icon-button" aria-label={label} title={label} {...props}>{children}</Button>;
}

export function IceSwitch({ label, checked, onChange, disabled }: { label: string; checked: boolean; onChange: (value: boolean) => void; disabled?: boolean }) {
  return <Switch.Root className="switch" checked={checked} onCheckedChange={onChange} aria-label={label} disabled={disabled}><Switch.Thumb className="switch-thumb" /></Switch.Root>;
}

export interface MenuAction { label: string; run?: () => void; shortcut?: string; icon?: ReactNode; checked?: boolean; disabled?: boolean; children?: MenuAction[]; divider?: boolean }
type MenuActions = MenuAction[] | (() => MenuAction[]);

function DropdownItems({ actions }: { actions: MenuActions }) {
  const items = typeof actions === 'function' ? actions() : actions;
  return items.map((item, index) => item.divider ? <Dropdown.Separator className="menu-rule" key={index} /> : item.children ?
    <Dropdown.Sub key={index}><Dropdown.SubTrigger className="menu-item" disabled={item.disabled}>{item.icon}{item.label}<ChevronRight className="menu-arrow" size={14} /></Dropdown.SubTrigger><Dropdown.Portal><Dropdown.SubContent className="ice-menu"><DropdownItems actions={item.children} /></Dropdown.SubContent></Dropdown.Portal></Dropdown.Sub> :
    <Dropdown.Item key={index} className="menu-item" onSelect={item.run} disabled={item.disabled}>{item.icon}{item.label}{item.checked && <Check className="menu-check" size={14} />}{item.shortcut && <kbd>{item.shortcut}</kbd>}</Dropdown.Item>);
}

export function Menu({ label, icon, actions, align = 'start', className = '', contentClassName = '', arrow = true }: { label: string; icon?: ReactNode; actions: MenuActions; align?: 'start' | 'end' | 'center'; className?: string; contentClassName?: string; arrow?: boolean }) {
  return <Dropdown.Root><Dropdown.Trigger asChild><Button title={label} className={className} variant="ghost">{icon}{label}{arrow && <ChevronDown size={12} />}</Button></Dropdown.Trigger><Dropdown.Portal><Dropdown.Content className={contentClassName ? 'ice-menu ' + contentClassName : 'ice-menu'} align={align} sideOffset={7}><DropdownItems actions={actions} /></Dropdown.Content></Dropdown.Portal></Dropdown.Root>;
}

function ContextItems({ actions }: { actions: MenuActions }) {
  const items = typeof actions === 'function' ? actions() : actions;
  return items.map((item, index) => item.divider ? <Context.Separator key={index} className="menu-rule" /> : item.children ?
    <Context.Sub key={index}><Context.SubTrigger disabled={item.disabled} className="menu-item">{item.icon}{item.label}<ChevronRight className="menu-arrow" size={14} /></Context.SubTrigger><Context.Portal><Context.SubContent className="ice-menu"><ContextItems actions={item.children} /></Context.SubContent></Context.Portal></Context.Sub> :
    <Context.Item key={index} onSelect={item.run} disabled={item.disabled} className="menu-item">{item.icon}{item.label}{item.checked && <Check className="menu-check" size={14} />}{item.shortcut && <kbd>{item.shortcut}</kbd>}</Context.Item>);
}

export function ContextMenu({ children, actions, onOpen }: { children: ReactNode; actions: MenuActions; onOpen?: () => void }) {
  return <Context.Root onOpenChange={open => { if (open) onOpen?.(); }}><Context.Trigger asChild>{children}</Context.Trigger><Context.Portal><Context.Content className="ice-menu"><ContextItems actions={actions} /></Context.Content></Context.Portal></Context.Root>;
}

type ModalFocusEvents = Pick<ComponentProps<typeof Dialog.Content>, 'onOpenAutoFocus' | 'onCloseAutoFocus' | 'onEscapeKeyDown'>;

export function Modal({ title, description, children, footer, onClose, wide = false, className = '', onCloseAutoFocus, ...focusEvents }: { title: string; description?: string; children: ReactNode; footer?: ReactNode; onClose: () => void; wide?: boolean; className?: string } & ModalFocusEvents) {
  const { t } = useTranslation();
  const previous = useRef(document.activeElement as HTMLElement | null);
  return <Dialog.Root open onOpenChange={open => { if (!open) onClose(); }}><Dialog.Portal><Dialog.Overlay className="modal-overlay" /><Dialog.Content className={'modal-content ' + (wide ? 'wide ' : '') + className} {...(description ? {} : { 'aria-describedby': undefined })} {...focusEvents} onCloseAutoFocus={onCloseAutoFocus ?? (event => { if (previous.current?.isConnected) { event.preventDefault(); previous.current.focus(); } })}><header className="modal-header"><Dialog.Title>{title}</Dialog.Title><Dialog.Close asChild><IconButton label={t('close')}><X size={17} /></IconButton></Dialog.Close></header>{description && <Dialog.Description className="modal-description">{description}</Dialog.Description>}<div className="modal-body">{children}</div>{footer && <footer className="modal-footer">{footer}</footer>}</Dialog.Content></Dialog.Portal></Dialog.Root>;
}

export function Empty({ icon, title, hint, children }: { icon: ReactNode; title: string; hint?: string; children?: ReactNode }) {
  return <div className="empty-state"><span className="empty-icon" aria-hidden="true">{icon}</span><h3>{title}</h3>{hint && <p>{hint}</p>}{children && <div className="empty-actions">{children}</div>}</div>;
}

export function ThemeSwatch({ theme }: { theme: Theme }) {
  return <span className="theme-preview" data-color={theme.toLowerCase().replaceAll('_', '-')}><span /><span /></span>;
}

export function ThemeCards({ value, onChange }: { value: Theme; onChange: (theme: Theme) => void }) {
  const { t } = useTranslation();
  return <div className="theme-grid">{themeIds.map(theme => <Button key={theme} className={'theme-card' + (theme === value ? ' is-selected' : '')} aria-pressed={theme === value} onClick={() => onChange(theme)}><ThemeSwatch theme={theme} />{t(themeNames[theme])}</Button>)}</div>;
}

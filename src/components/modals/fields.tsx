import { lazy, Suspense, type ComponentProps, useId, useRef, useState, type HTMLInputTypeAttribute, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { attempt } from '../../stores/workspace';
import { Button, IceSwitch, Modal } from '../ui';

export type Choice<Value extends string = string> = readonly [Value, string];
export const lines = (text: string) => text.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
export const sortChoices = [['ORIGINAL', 'original'], ['NAME', 'name'], ['LATENCY', 'latency']] as const;
export const modeChoices = [['RULE', 'rule'], ['GLOBAL', 'global'], ['DIRECT', 'direct']] as const;
export const balanceChoices = [['ROUND_ROBIN', 'round-robin'], ['CONSISTENT_HASHING', 'consistent-hashing'], ['STICKY_SESSIONS', 'sticky-sessions'], ['LEAST_PING', 'url-test'], ['LEAST_LOAD', 'fallback'], ['RANDOM', 'random']] as const;
export const literals = <Value extends string>(values: readonly Value[]): Choice<Value>[] => values.map(value => [value, value]);

function Field({ label, children, wide }: { label: string; children: (id: string) => ReactNode; wide?: boolean }) {
  const id = useId();
  return <div className={'field' + (wide ? ' full' : '')}><label htmlFor={id}>{label}</label>{children(id)}</div>;
}

export function TextField({ label, value, onChange, type = 'text', placeholder, wide = false }: { label: string; value: string; onChange: (value: string) => void; type?: HTMLInputTypeAttribute; placeholder?: string; wide?: boolean }) {
  return <Field label={label} wide={wide}>{id => <input className="field-control" id={id} type={type} value={value} placeholder={placeholder} autoComplete="off" spellCheck={false} onChange={event => onChange(event.target.value)} />}</Field>;
}

export function NumberField({ label, value, onChange, min, max }: { label: string; value: number; onChange: (value: number) => void; min: number; max: number }) {
  return <Field label={label}>{id => <input className="field-control" id={id} type="number" inputMode="numeric" value={value || (min === 0 ? 0 : '')} min={min} max={max} onChange={event => onChange(Number(event.target.value))} />}</Field>;
}

export function SelectField<Value extends string>({ label, value, options, onChange, disabled }: { label: string; value: Value; options: readonly Choice<Value>[]; onChange: (value: Value) => void; disabled?: boolean }) {
  return <Field label={label}>{id => <select className="field-control" id={id} value={value} disabled={disabled} onChange={event => onChange(event.target.value as Value)}>{options.map(([key, name]) => <option key={key} value={key}>{name}</option>)}</select>}</Field>;
}

export function ToggleField({ label, checked, onChange, disabled }: { label: string; checked: boolean; onChange: (value: boolean) => void; disabled?: boolean }) {
  return <div className="field-toggle"><span>{label}</span><IceSwitch label={label} checked={checked} onChange={onChange} disabled={disabled} /></div>;
}

export function TextArea({ label, value, onChange, rows = 5, placeholder, readOnly }: { label: string; value: string; onChange?: (value: string) => void; rows?: number; placeholder?: string; readOnly?: boolean }) {
  return <Field label={label} wide>{id => <textarea className="field-control" id={id} value={value} readOnly={readOnly} rows={rows} placeholder={placeholder} spellCheck={false} onChange={event => onChange?.(event.target.value)} />}</Field>;
}

const YamlEditor = lazy(() => import("./YamlField"));

export function YamlField(props: ComponentProps<typeof YamlEditor>) {
  return <Suspense fallback={<div className="full">{props.label}</div>}><YamlEditor {...props} /></Suspense>;
}

export function Tabs({ items, value, onChange }: { items: readonly Choice[]; value: string; onChange: (tab: string) => void }) {
  return <div className="segmented settings-tabs">{items.map(([key, name]) => <button key={key} type="button" aria-pressed={key === value} onClick={() => onChange(key)}>{name}</button>)}</div>;
}

export function FormModal({ title, description, children, onClose, onSave, saveLabel, focusSaveOnOpen, disabled, wide = true, className }: { title: string; description?: string; children: ReactNode; onClose: () => void; onSave?: () => Promise<void>; saveLabel?: string; focusSaveOnOpen?: boolean; disabled?: boolean; wide?: boolean; className?: string }) {
  const { t } = useTranslation();
  const [saving, setSaving] = useState(false);
  const saveButton = useRef<HTMLButtonElement>(null);
  const lock = useRef(false);
  const submit = async () => {
    if (!onSave || lock.current) return;
    lock.current = true;
    setSaving(true);
    try {
      const saved = await attempt(async () => {
        await onSave();
        return true;
      });
      if (saved) onClose();
    }
    finally { lock.current = false; setSaving(false); }
  };
  const close = () => { if (!lock.current) onClose(); };
  return <Modal title={title} description={description} onClose={close} wide={wide} className={className}
    onOpenAutoFocus={focusSaveOnOpen ? event => {
      const button = saveButton.current;
      if (!button || button.disabled) return;
      event.preventDefault();
      button.focus();
    } : undefined}
    footer={<><Button variant="ghost" disabled={saving} onClick={close}>{t(onSave ? 'cancel' : 'close')}</Button>{onSave && <Button ref={saveButton} variant="primary" disabled={disabled || saving} onClick={() => void submit()}>{saving ? t('working') : t(saveLabel ?? 'saveApply')}</Button>}</>}>
    {children}
  </Modal>;
}

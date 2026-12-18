import { ArrowDown, ArrowUp, Check, Ellipsis, GripVertical, Plus, Search, Trash2 } from 'lucide-react';
import { useCallback, useDeferredValue, useMemo, useState } from 'react';
import { save } from '@tauri-apps/plugin-dialog';
import { useTranslation } from 'react-i18next';
import { routeName } from '../../i18n';
import { desktop } from '../../lib/tauri';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import type { RemoteRoutingRuleSet, RoutingProfile, RoutingRule } from '../../types/models';
import { Button, IconButton, Menu } from '../ui';
import { FormModal, NumberField, SelectField, Tabs, TextArea, TextField, ToggleField, lines, literals, modeChoices } from './fields';
import { TargetField, useTargetCatalog } from './TargetField';

const actions = [['PROXY', 'proxy'], ['DIRECT', 'direct'], ['BLOCK', 'block']] as const;
const formats = ['DOMAIN_LIST', 'IP_LIST', 'CLASH_CLASSICAL', 'CLASH_DOMAIN', 'CLASH_IPCIDR'] as const;
const alternatives = ['domains', 'ips', 'processNames', 'source'] as const;
const stockRuleNames: Record<string, [string, string]> = { china: ['China', 'chinaDomains'], 'china-ip': ['China IP', 'chinaIps'], lan: ['LAN', 'lan'], blocked: ['Blocked destinations', 'blockedDomains'] };

function cleanRule(rule: RoutingRule): RoutingRule {
  return {
    ...rule,
    domains: lines(rule.domains.join('\n')),
    ips: lines(rule.ips.join('\n')),
    source: lines(rule.source.join('\n')),
    processNames: rule.processNames && lines(rule.processNames.join('\n')),
    port: rule.port.trim(),
    sourcePort: rule.sourcePort.trim(),
  };
}

function RuleDetails({ rule, index, name, onChange, targets }: { rule: RoutingRule; index: number; name: string; onChange: (change: Partial<RoutingRule>) => void; targets: ReturnType<typeof useTargetCatalog> }) {
  const { t } = useTranslation();
  const [advanced, setAdvanced] = useState(() => Boolean(rule.source.length || rule.processNames?.length || rule.port || rule.sourcePort || rule.network || rule.protocols.length));
  const label = name || t('unnamedRule');
  const actionChoices = actions.map(([key, title]) => [key, t(title)] as const);
  const target = rule.outboundTargetId ?? '';
  const matchField = (key: typeof alternatives[number], placeholder: string) => <TextArea key={key} label={t(key)} rows={2} value={(rule[key] ?? []).join('\n')} onChange={value => onChange({ [key]: value.split('\n') })} placeholder={placeholder} />;
  const activeConditionCount = [
    rule.domains.some(v => v.trim()),
    rule.ips.some(v => v.trim()),
    (rule.processNames ?? []).some(v => v.trim()),
    rule.source.some(v => v.trim()),
    Boolean(rule.port.trim()),
    Boolean(rule.sourcePort.trim()),
    Boolean(rule.network),
  ].filter(Boolean).length;

  return <div className="routing-detail-scroll">
    <div className="routing-detail-heading"><h3 title={label}>{index + 1}. {label}</h3><ToggleField label={t('enabled')} checked={rule.enabled} onChange={enabled => onChange({ enabled })} /></div>
    <div className="routing-detail-fields field-grid">
      <TextField label={t('name')} value={name} onChange={name => onChange({ name })} wide />
      <SelectField label={t('action')} value={rule.action} disabled={Boolean(target)} onChange={action => onChange({ action })} options={actionChoices} />
      <TargetField label={t('outbound')} value={target} onChange={outbound => onChange({ outboundTargetId: outbound || null })} catalog={targets} emptyLabel={t('defaultOutbound')} missingLabel={t('missingOutbound')} />
    </div>
    <div className="routing-detail-fields field-grid">
      <header className="full"><h4>{t('matchConditions')}</h4><p className="muted">{t('matchConditionsHint')}</p></header>
      {activeConditionCount >= 2 && <div className="full" role="note" style={{ padding: '8px 10px', borderRadius: 6, background: 'rgba(245, 158, 11, 0.12)', border: '1px solid rgba(245, 158, 11, 0.35)', color: 'var(--text-primary)', fontSize: 12, lineHeight: 1.5 }}>{t('multiConditionAndWarning')}</div>}
      {matchField('domains', 'example.com\ngeosite:cn')}
      {matchField('ips', '192.0.2.0/24\ngeoip:cn')}
      <details className="routing-advanced full" open={advanced} onToggle={event => setAdvanced(event.currentTarget.open)}>
        <summary>{t('advancedConditions')}</summary>
        <div className="field-grid">
          <SelectField label={t('network')} value={rule.network} onChange={network => onChange({ network })} options={ [['', t('allNetworks')], ...literals(['tcp', 'udp', 'tcp,udp'] as const)] } />
          <div />
          <TextField label={t('port')} value={rule.port} onChange={port => onChange({ port })} />
          <TextField label={t('sourcePort')} value={rule.sourcePort} onChange={sourcePort => onChange({ sourcePort })} />
          {matchField('processNames', 'example.exe')}
          {matchField('source', '192.0.2.0/24')}
          <TextArea label={t('legacyProtocols')} rows={2} value={rule.protocols.join('\n')} onChange={value => onChange({ protocols: value.split('\n') })} />
        </div>
      </details>
    </div>
  </div>;
}

function newRule(): RoutingRule {
  return { id: crypto.randomUUID(), name: '', enabled: true, action: 'PROXY', domains: [], ips: [], port: '', source: [], sourcePort: '', network: '', protocols: [] };
}

function reorder<T extends { id: string }>(items: T[], id: string, target: string) {
  const old = items.findIndex(item => item.id === id);
  const next = items.findIndex(item => item.id === target);
  if (old < 0 || next < 0 || old === next) return items;
  const result = [...items];
  const [entry] = result.splice(old, 1);
  if (entry) result.splice(next, 0, entry);
  return result;
}

export default function RoutingSettingsModal({ data, onClose }: { data: Bootstrap; onClose: () => void }) {
  const { t } = useTranslation();
  const [tab, setTab] = useState('routing');
  const [profiles, setProfiles] = useState([...data.desktopSettings.routingProfiles].sort((a, b) => a.sortOrder - b.sortOrder));
  const [selected, setSelected] = useState(data.desktopSettings.activeRoutingProfileId);
  const [remote, setRemote] = useState(data.appSettings.remoteRuleSets);
  const [ruleId, setRuleId] = useState('');
  const [remoteId, setRemoteId] = useState(data.appSettings.remoteRuleSets[0]?.id ?? '');
  const [query, setQuery] = useState('');
  const [imported, setImported] = useState<string>();
  const profile = profiles.find(item => item.id === selected) ?? profiles[0];
  const rule = profile?.rules.find(item => item.id === ruleId) ?? profile?.rules[0];
  const provider = remote.find(item => item.id === remoteId);
  const actionChoices = actions.map(([key, label]) => [key, t(label)] as const);
  const targets = useTargetCatalog(data.store, 'routing');
  const ruleName = useCallback((item: RoutingRule) => {
    const stock = profile?.isBuiltin && stockRuleNames[item.id];
    return stock && stock[0] === item.name ? t(stock[1]) : item.name;
  }, [profile?.isBuiltin, t]);
  const ruleAction = useCallback((item: RoutingRule) => {
    if (!item.outboundTargetId) return t(actions.find(([key]) => key === item.action)?.[1] ?? 'proxy');
    const target = targets.entries.get(item.outboundTargetId);
    return target ? t(target.id.startsWith('group:') ? 'group' : 'node') + ' · ' + target.name : t('missingOutbound');
  }, [t, targets.entries]);
  const deferredQuery = useDeferredValue(query);
  const term = deferredQuery.trim().toLocaleLowerCase();
  const filtered = useMemo(() => (profile?.rules ?? []).map((item, index) => ({ item, index })).filter(({ item }) => !term || [
    ruleName(item) || t('unnamedRule'), item.name, ruleAction(item), item.action,
    ...alternatives.flatMap(field => item[field] ?? []), item.port, item.sourcePort, item.network, ...item.protocols,
  ].some(value => value.toLocaleLowerCase().includes(term))), [profile?.rules, term, ruleName, ruleAction, t]);
  const edit = (change: Partial<RoutingProfile>) => setProfiles(old => old.map(item => item.id === profile?.id ? { ...item, ...change } : item));
  const changeRule = (id: string, change: Partial<RoutingRule>) => edit({ rules: (profile?.rules ?? []).map(item => item.id === id ? { ...item, ...change } : item) });
  const editRemote = (change: Partial<RemoteRoutingRuleSet>) => setRemote(old => old.map(item => item.id === remoteId ? { ...item, ...change } : item));
  const selectProfile = (id: string) => { setSelected(id); setRuleId(''); setQuery(''); };
  const add = (copy?: RoutingProfile) => {
    const item: RoutingProfile = { id: crypto.randomUUID(), name: copy ? routeName(copy, t) + ' (' + t('clone') + ')' : t('newProfile'), mode: copy?.mode ?? 'RULE', rules: copy?.rules.map(rule => ({ ...rule, id: crypto.randomUUID() })) ?? [], sortOrder: profiles.length };
    setProfiles(old => [...old, item]);
    selectProfile(item.id);
  };
  const exportRules = (yaml: boolean) => { if (profile) void attempt(async () => {
    const path = await save({ defaultPath: yaml ? 'routing.yaml' : 'routing.json' });
    const rules = profile.rules.map(cleanRule);
    if (path) await desktop.saveFile(path, yaml ? await desktop.exportRules(rules) : JSON.stringify(rules, null, 2));
  }); };
  const appendRules = (profileId: string, rules: RoutingRule[]) => setProfiles(old => old.map(item => item.id === profileId ? { ...item, rules: [...item.rules, ...rules] } : item));
  const importRules = async (profileId: string, input: string) => {
    const parsed = (await desktop.parseRules(input)).map(item => ({ ...item, id: crypto.randomUUID() }));
    appendRules(profileId, parsed);
    setImported(current => current === input ? undefined : current);
  };
  const apply = async () => {
    const state = useWorkspace.getState();
    if (JSON.stringify(profiles) !== JSON.stringify(data.desktopSettings.routingProfiles)) {
      state.setSnapshot(await desktop.saveRouting(profiles.map((item, sortOrder) => ({ ...item, sortOrder, rules: item.rules.map(cleanRule) }))));
    }
    if (JSON.stringify(remote) !== JSON.stringify(data.appSettings.remoteRuleSets)) state.setSnapshot(await desktop.saveRemoteRules(remote));
  };
  const invalid = profiles.some(item => !item.name.trim()) || remote.some(item => !item.name.trim() || !item.url.startsWith('https://') || item.updateIntervalHours < 0 || item.updateIntervalHours > 720);
  const ruleIndex = rule && profile ? profile.rules.indexOf(rule) : -1;
  const moveRule = (offset: number) => {
    const neighbor = profile?.rules[ruleIndex + offset];
    if (profile && rule && neighbor) edit({ rules: reorder(profile.rules, rule.id, neighbor.id) });
  };
  const removeRule = () => {
    if (!profile || !rule) return;
    setRuleId((profile.rules[ruleIndex + 1] ?? profile.rules[ruleIndex - 1])?.id ?? '');
    edit({ rules: profile.rules.filter(item => item.id !== rule.id) });
  };

  return <FormModal title={t('routing')} onClose={onClose} onSave={apply} disabled={invalid} className="routing-settings">
    <Tabs value={tab} items={ [['routing', t('routeProfiles')], ['remoteRules', t('remoteRules')]] } onChange={setTab} />
    {tab === 'routing' && profile && <div className="routing-layout">
      <nav className="routing-schemes" aria-label={t('routeProfiles')}>
        <Button className="routing-new-profile" onClick={() => add()}><Plus size={14} />{t('newProfile')}</Button>
        <div className="routing-scheme-list">
          {profiles.map(item => <Button key={item.id} className="routing-profile" variant="ghost" aria-pressed={item.id === profile.id} draggable
            onDragStart={event => event.dataTransfer.setData('application/x-icedesk-route', item.id)}
            onDragOver={event => { if (event.dataTransfer.types.includes('application/x-icedesk-route')) event.preventDefault(); }}
            onDrop={event => {
              event.preventDefault();
              setProfiles(current => reorder(current, event.dataTransfer.getData('application/x-icedesk-route'), item.id));
            }} onClick={() => selectProfile(item.id)}>
            <span>{routeName(item, t)}</span>{item.id === data.desktopSettings.activeRoutingProfileId && <Check size={14} aria-label={t('active')} />}
          </Button>)}
        </div>
      </nav>
      <div className="routing-profile-editor">
        <div className="routing-profile-header">
          <TextField label={t('name')} value={routeName(profile, t)} onChange={name => edit({ name })} />
          <SelectField label={t('proxyMode')} value={profile.mode} options={modeChoices.map(([key, value]) => [key, t(value)])} onChange={mode => edit({ mode })} />
          <Menu className="routing-menu" label={t('more')} icon={<Ellipsis size={17} />} arrow={false} align="end" actions={[
            { label: t('clone'), run: () => add(profile) },
            { label: t('delete'), disabled: Boolean(profile.isBuiltin) || profiles.length < 2, run: () => { setProfiles(old => old.filter(item => item.id !== profile.id)); selectProfile(''); } },
            { label: '', divider: true },
            { label: t('importRules'), run: () => setImported(current => current === undefined ? '' : undefined) },
            { label: t('exportRulesJson'), run: () => exportRules(false) },
            { label: t('exportRulesYaml'), run: () => exportRules(true) },
          ]} />
        </div>
        {imported !== undefined && <div className="routing-import">
          <TextArea label={t('importRules')} value={imported} onChange={setImported} rows={3} placeholder="JSON / YAML" />
          <div className="inline-actions"><Button variant="ghost" onClick={() => setImported(undefined)}>{t('cancel')}</Button><Button disabled={!imported.trim()} onClick={() => void attempt(() => importRules(profile.id, imported))}>{t('add')}</Button></div>
        </div>}
        <div className="routing-rule-workspace">
          <section className="routing-rule-list" aria-label={t('routeRules')}>
            <header>
              <h3>{t('routeRules')} <span className="muted">{profile.rules.length}</span></h3>
              <IconButton label={t('addRule')} onClick={() => { const entry = newRule(); appendRules(profile.id, [entry]); setRuleId(entry.id); setQuery(''); }}><Plus size={17} /></IconButton>
            </header>
            <label className="searchbox"><Search size={14} aria-hidden="true" /><input type="search" aria-label={t('searchRules')} placeholder={t('searchRules')} value={query} onChange={event => setQuery(event.target.value)} />{query && <IconButton label={t('clearSearch')} onClick={() => setQuery('')}>×</IconButton>}</label>
            <div className="routing-rule-rows" tabIndex={0} aria-label={t('routeRules')}>
              {filtered.map(({ item, index }) => {
                const label = ruleName(item) || t('unnamedRule');
                const criteria = alternatives.flatMap(field => item[field] ?? []).filter(value => value.trim());
                const summary = [...criteria, item.network, item.port && t('port') + ' ' + item.port, item.sourcePort && t('sourcePort') + ' ' + item.sourcePort].filter(Boolean).join(', ');
                const outbound = ruleAction(item);
                return <div key={item.id} className="routing-rule-row" data-selected={item.id === rule?.id} data-enabled={item.enabled}
                  onDragOver={event => { if (!term && event.dataTransfer.types.includes('application/x-icedesk-rule')) event.preventDefault(); }}
                  onDrop={event => { if (!term) { event.preventDefault(); edit({ rules: reorder(profile.rules, event.dataTransfer.getData('application/x-icedesk-rule'), item.id) }); } }}>
                  <span className="rule-grip" aria-hidden="true" draggable={!term} onDragStart={event => event.dataTransfer.setData('application/x-icedesk-rule', item.id)}><GripVertical size={13} /></span>
                  <input type="checkbox" aria-label={t('enabled') + ' · ' + label} checked={item.enabled} onChange={event => changeRule(item.id, { enabled: event.target.checked })} />
                  <button className="routing-rule-select" type="button" aria-pressed={item.id === rule?.id} onClick={() => setRuleId(item.id)}>
                    <strong title={label}>{index + 1}. {label}</strong>
                    <small title={[outbound, summary].filter(Boolean).join(' · ')}><span className="rule-outbound" data-action={item.outboundTargetId ? 'TARGET' : item.action}>{outbound}</span>{summary && ' · ' + summary}</small>
                  </button>
                </div>;
              })}
              {!filtered.length && <p className="routing-empty muted">{t(term ? 'noMatchingRules' : 'noRoutingRules')}</p>}
            </div>
            <footer>
              <div className="routing-reorder">
                <IconButton label={t('up')} disabled={!rule || ruleIndex === 0 || !!term} onClick={() => moveRule(-1)}><ArrowUp size={15} /></IconButton>
                <IconButton label={t('down')} disabled={!rule || ruleIndex === profile.rules.length - 1 || !!term} onClick={() => moveRule(1)}><ArrowDown size={15} /></IconButton>
                <IconButton label={t('delete')} disabled={!filtered.some(({ item }) => item.id === rule?.id)} onClick={removeRule}><Trash2 size={14} /></IconButton>
              </div>
              <p className="muted">{t(term ? 'clearRuleFilterToReorder' : profile.mode !== 'RULE' ? 'rulesNeedRuleMode' : 'firstRuleWins')}</p>
            </footer>
          </section>
          <section className="routing-detail" aria-label={t('ruleDetails')}>
            {rule ? <RuleDetails key={profile.id + ':' + rule.id} rule={rule} index={ruleIndex} name={ruleName(rule)} targets={targets} onChange={change => changeRule(rule.id, change)} /> : <p className="routing-empty muted">{t('noRuleSelected')}</p>}
          </section>
        </div>
      </div>
    </div>}
    {tab === 'remoteRules' && <div className="settings-split routing-remote"><div className="settings-sidebar"><Button onClick={() => {
      const id = crypto.randomUUID(); setRemote(old => [...old, { id, name: '', url: '', format: 'CLASH_CLASSICAL', action: 'PROXY', updateIntervalHours: 24, enabled: true }]); setRemoteId(id);
    }}>{t('addRuleSet')}</Button>{remote.map(item => <Button aria-pressed={item.id === remoteId} key={item.id} onClick={() => setRemoteId(item.id)}>{item.name || t('addRuleSet')}</Button>)}</div><div className="settings-card field-grid">
      <div className="full"><Button disabled={!data.runtimeStatus.running} onClick={() => void attempt(async () => { await desktop.refreshRemoteRules(); useWorkspace.getState().toast({ level: 'success', title: 'saved' }); })}>{t('refreshRemote')}</Button></div>
      {provider && <><TextField label={t('name')} value={provider.name} onChange={name => editRemote({ name })} /><ToggleField label={t('enabled')} checked={provider.enabled} onChange={enabled => editRemote({ enabled })} /><TextField label="HTTPS URL" value={provider.url} onChange={url => editRemote({ url })} wide /><SelectField label={t('format')} value={provider.format} onChange={format => editRemote({ format })} options={literals(formats)} /><SelectField label={t('action')} value={provider.action} onChange={action => editRemote({ action })} options={actionChoices} /><NumberField label={t('intervalHours')} value={provider.updateIntervalHours} onChange={updateIntervalHours => editRemote({ updateIntervalHours })} min={0} max={720} /><div className="full"><Button variant="danger" onClick={() => { setRemote(old => old.filter(item => item.id !== provider.id)); setRemoteId(''); }}>{t('delete')}</Button></div></>}
    </div></div>}
  </FormModal>;
}

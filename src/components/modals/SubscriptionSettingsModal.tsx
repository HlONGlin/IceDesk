import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { bytes, dateTime } from '../../lib/format';
import { groupsInOrder } from '../../lib/profiles';
import { desktop } from '../../lib/tauri';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { Bootstrap, GroupConversion } from '../../types/ipc';
import type { LocalGroup, Subscription } from '../../types/models';
import { Button } from '../ui';
import { FormModal, NumberField, SelectField, TextArea, TextField, ToggleField, balanceChoices, sortChoices } from './fields';
import { Members } from './Members';
import { TargetField, useTargetCatalog } from './TargetField';

const regions = [
  ['hongKong', /香港|Hong[ -]?Kong|🇭🇰|\bHK\b/i],
  ['japan', /日本|東京|东京|Japan|Tokyo|🇯🇵|\bJP\b/i],
  ['unitedStates', /美国|美國|United States|🇺🇸|\bUS\b/i],
  ['singapore', /新加坡|狮城|獅城|Singapore|🇸🇬|\bSG\b/i],
] as const;

export default function SubscriptionSettingsModal({ data, id, onClose }: { data: Bootstrap; id?: string; onClose: () => void }) {
  const { t } = useTranslation();
  const groups = groupsInOrder(data.store);
  const group = groups.find(item => item.id === id);
  const [showUrl, setShowUrl] = useState(false);
  const [draft, setDraft] = useState<LocalGroup | Subscription | undefined>(group);
  const [subscriptionDraft, setSubscriptionDraft] = useState<Subscription>();
  const beginEdit = (value: LocalGroup | Subscription | undefined) => {
    setSubscriptionDraft(undefined);
    setDraft(value);
  };
  const choose = (target: string) => beginEdit(groups.find(item => item.id === target));
  const first = () => ({ id: crypto.randomUUID(), name: '', sort: 'ORIGINAL' as const });
  const createGroup = () => beginEdit({ ...first(), balanceNodeIds: [], balanceTestUrl: data.appSettings.testUrl, balanceIntervalSeconds: 300 });
  const regionGroup = (value: string) => {
    const region = regions.find(([key]) => key === value);
    if (!region) return;
    const [key, match] = region;
    const members = data.store.servers.filter(node => !node.customRawYaml && match.test(node.name));
    beginEdit({ ...first(), name: t(key), balanceNodeIds: members.map(node => node.id), balanceTestUrl: data.appSettings.testUrl, balanceIntervalSeconds: 300 });
  };
  const subscriptionDefaults = { url: '', downloadBytes: 0, uploadBytes: 0, downloadedConfigBytes: 0, updatedAt: 0, updateIntervalHours: 24 };
  const createSub = () => beginEdit({ ...first(), ...subscriptionDefaults });
  const edit = (update: Partial<LocalGroup & Subscription>) => setDraft(old => old && ({ ...old, ...update }));
  const subscription = draft && 'url' in draft ? draft : undefined;
  const local = draft && !('url' in draft) ? draft : undefined;
  const original = groups.find(item => item.id === draft?.id);
  const converting = original && original.subscription !== Boolean(subscription);
  const changeKind = (kind: GroupConversion['kind']) => {
    if (!draft) return;
    const { id, name, sort, frontNodeId, landingNodeId, balanceStrategy } = draft;
    const shared = {
      id, name, sort, frontNodeId, landingNodeId, balanceStrategy,
      balanceNodeIds: draft.balanceNodeIds ?? [],
      balanceTestUrl: draft.balanceTestUrl ?? '',
      balanceIntervalSeconds: draft.balanceIntervalSeconds ?? 300,
    };
    if (kind === 'local' && subscription) {
      setSubscriptionDraft(subscription);
      setDraft(shared);
    } else if (kind === 'subscription' && local) {
      const previous = subscriptionDraft ?? local.pausedSubscription?.subscription;
      setDraft({ ...subscriptionDefaults, ...previous, ...shared });
    }
  };
  const nodeTargets = useTargetCatalog(data.store, 'chain', draft?.id);
  const saveGroup = async () => {
    if (draft) {
      const state = useWorkspace.getState();
      if (converting) {
        const conversion: GroupConversion = 'url' in draft ? { kind: 'subscription', group: draft } : { kind: 'local', group: draft };
        state.setStore(await desktop.convertGroup(conversion));
        return;
      }
      state.setStore(await ('url' in draft ? desktop.saveSubscription(draft) : desktop.saveLocalGroup(draft)));
      await desktop.selectGroup(draft.id);
    }
  };
  let validUrl = !subscription;
  if (subscription) {
    try { const url = new URL(subscription.url); validUrl = url.protocol === 'https:' || (url.protocol === 'http:' && data.desktopSettings.allowInsecureSubscriptions); }
    catch { validUrl = false; }
  }
  const interval = draft?.balanceIntervalSeconds ?? 300;
  return <FormModal title={t('manageGroups')} onClose={onClose} onSave={draft ? saveGroup : undefined} disabled={!draft?.name.trim() || !validUrl || interval < 10 || interval > 86400 || Boolean(subscription && (subscription.updateIntervalHours < 0 || subscription.updateIntervalHours > 720))}>
    <div className="settings-split">
      <div className="settings-sidebar"><Button onClick={createGroup}>{t('newGroup')}</Button><Button onClick={createSub}>{t('newSubscription')}</Button><SelectField label={t('regionGroups')} value="" onChange={regionGroup} options={ [['', t('regions')], ...regions.filter(([, pattern]) => data.store.servers.some(node => !node.customRawYaml && pattern.test(node.name))).map(([key]) => [key, t(key)] as const)] } />{groups.map(item => <Button key={item.id} aria-pressed={draft?.id === item.id} onClick={() => choose(item.id)}>{item.name}</Button>)}</div>
      {!draft ? <div className="settings-card"><p>{t('chooseGroup')}</p></div> : <div className="settings-card field-grid">
        <TextField label={t('name')} value={draft.name} onChange={name => edit({ name })} />
        <SelectField<GroupConversion['kind']> label={t('groupType')} value={subscription ? 'subscription' : 'local'} onChange={changeKind} options={ [['local', t('localGroupType')], ['subscription', t('subscriptionGroupType')]] } />
        {converting && <p className="muted full">{t(subscription ? 'convertToSubscriptionHint' : 'convertToLocalHint')}</p>}
        <SelectField label={t('sort')} value={draft.sort} onChange={sort => edit({ sort })} options={sortChoices.map(([key, label]) => [key, t(label)])} />
        {subscription && <>
          <ToggleField label={t('showSubscriptionUrl')} checked={showUrl} onChange={setShowUrl} />
          <TextField type={showUrl ? 'text' : 'password'} label={t('subscriptionUrl')} value={subscription.url} onChange={url => edit({ url })} wide />
          {subscription.url && !validUrl && <p className="form-error full">{t('invalidSubscriptionUrl')}</p>}
          <ToggleField label={t('enabled')} checked={subscription.enabled ?? true} onChange={enabled => edit({ enabled })} />
          <NumberField label={t('intervalHours')} value={subscription.updateIntervalHours} min={0} max={720} onChange={updateIntervalHours => edit({ updateIntervalHours })} />
          <TextField label="User-Agent" value={subscription.userAgent ?? ''} onChange={userAgent => edit({ userAgent })} wide />
          <TextArea label={t('subscriptionHeaders')} value={subscription.requestHeaders ?? ''} onChange={requestHeaders => edit({ requestHeaders: requestHeaders || undefined })} placeholder={t('subscriptionHeadersHint')} rows={3} />
          <TextField label={t('includeFilter')} value={subscription.includeFilter ?? ''} onChange={includeFilter => edit({ includeFilter })} />
          <TextField label={t('excludeFilter')} value={subscription.excludeFilter ?? ''} onChange={excludeFilter => edit({ excludeFilter })} />
          <div className="full quota"><span>{bytes(subscription.uploadBytes + subscription.downloadBytes)} / {subscription.totalBytes ? bytes(subscription.totalBytes) : '—'}</span>{Boolean(subscription.totalBytes) && <progress aria-label={t('quota')} max={subscription.totalBytes} value={Math.min(subscription.totalBytes ?? 0, subscription.uploadBytes + subscription.downloadBytes)} />}<span>{t('expires')} · {dateTime((subscription.expireAt ?? 0) * 1000)}</span></div>
        </>}
        <TargetField key={draft.id + '-front'} label={t('frontNodeId')} value={draft.frontNodeId ?? ''} onChange={value => edit({ frontNodeId: value || null })} catalog={nodeTargets} emptyLabel={t('noTargetNode')} missingLabel={t('missingTargetNode')} />
        <TargetField key={draft.id + '-landing'} label={t('landingNodeId')} value={draft.landingNodeId ?? ''} onChange={value => edit({ landingNodeId: value || null })} catalog={nodeTargets} emptyLabel={t('noTargetNode')} missingLabel={t('missingTargetNode')} />
        <SelectField label={t('strategy')} value={draft.balanceStrategy ?? ''} onChange={balanceStrategy => edit({ balanceStrategy: balanceStrategy || null })} options={ [['', 'select'], ...balanceChoices] } />
        {draft.balanceStrategy && <><NumberField label={t('intervalSeconds')} value={interval} min={10} max={86400} onChange={balanceIntervalSeconds => edit({ balanceIntervalSeconds })} /><TextField label={t('testUrl')} value={draft.balanceTestUrl ?? ''} placeholder={data.appSettings.testUrl} onChange={balanceTestUrl => edit({ balanceTestUrl })} wide /></>}
        {(local || draft.balanceStrategy || Boolean(draft.balanceNodeIds?.length)) && <Members store={data.store} ids={draft.balanceNodeIds ?? []} onChange={balanceNodeIds => edit({ balanceNodeIds })} />}
        {original && !converting && <div className="full inline-actions">{subscription && <Button onClick={() => void attempt(async () => {
          const store = await desktop.updateSubscriptions(draft.id, false);
          useWorkspace.getState().setStore(store);
          const updated = store.subscriptions.find(item => item.id === draft.id);
          if (updated) edit({ updatedAt: updated.updatedAt, uploadBytes: updated.uploadBytes, downloadBytes: updated.downloadBytes, totalBytes: updated.totalBytes, expireAt: updated.expireAt });
        })}>{t('refresh')}</Button>}<Button variant="danger" onClick={() => useWorkspace.getState().open({ name: 'confirm', text: t('delete') + ' “' + draft.name + '”?', confirm: async () => {
          const state = useWorkspace.getState();
          state.setStore(await (subscription ? desktop.deleteSubscription(draft.id) : desktop.deleteLocalGroup(draft.id)));
        } })}>{t('delete')}</Button></div>}
      </div>}
    </div>
  </FormModal>;
}

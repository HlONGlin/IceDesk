import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { desktop } from '../../lib/tauri';
import { attempt, useWorkspace } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import { Button } from '../ui';
import { FormModal, SelectField, Tabs, TextArea, TextField, ToggleField, YamlField, lines } from './fields';

export default function DnsSettingsModal({ data, onClose }: { data: Bootstrap; onClose: () => void }) {
  const { t } = useTranslation();
  const [tab, setTab] = useState('dnsBasic');
  const [app, setApp] = useState(data.appSettings);
  const [desk, setDesk] = useState(data.desktopSettings);
  const [hosts, setHosts] = useState(Object.entries(desk.dnsHosts).map(([host, value]) => host + ' = ' + value).join('\n'));
  const hostLines = lines(hosts).map(line => line.split('=').map(word => word.trim()));
  const validHosts = hostLines.every(parts => parts.length === 2 && Boolean(parts[0] && parts[1]));
  return <FormModal title={t('dns')} onClose={onClose} disabled={!validHosts} onSave={async () => {
    const mapping = Object.fromEntries(hostLines.map(([key, value]) => [key!, value!]));
    useWorkspace.getState().setSnapshot(await desktop.saveDns({ ...app, dnsServers: app.dnsServers.map(value => value.trim()).filter(Boolean) }, { ...desk, dnsHosts: mapping, fakeIpFilter: desk.fakeIpFilter.map(value => value.trim()).filter(Boolean) }));
  }}>
    <Tabs items={['dnsBasic', 'dnsAdvanced', 'dnsCustom'].map(key => [key, t(key)])} value={tab} onChange={setTab} />
    <div className="settings-card field-grid">
      {tab === 'dnsBasic' && <>
        <div className="full">
          <SelectField label={t('dnsMode')} value={app.fakeDns ? 'fake-ip' : 'redir-host'}
            options={[['fake-ip', 'Fake-IP'], ['redir-host', 'Redir-Host']]}
            onChange={mode => setApp({ ...app, fakeDns: mode === 'fake-ip' })} />
          <small aria-live="polite">{t(app.fakeDns ? 'dnsFakeHint' : 'dnsRedirHint')}</small>
        </div>
        <TextField label={t('domesticDns')} value={app.domesticDns} onChange={value => setApp({ ...app, domesticDns: value })} />
        <TextField label={t('remoteDns')} value={app.remoteDns} onChange={value => setApp({ ...app, remoteDns: value })} />
        <TextField label={t('proxyServerDns')} value={desk.proxyServerDns} placeholder={app.domesticDns} onChange={value => setDesk({ ...desk, proxyServerDns: value })} />
        <ToggleField label={t('dnsProxyEnabled')} checked={app.dnsProxyEnabled} onChange={value => setApp({ ...app, dnsProxyEnabled: value })} />
        <ToggleField label="IPv6" checked={app.ipv6Enabled} onChange={value => setApp({ ...app, ipv6Enabled: value })} />
        <TextArea label={t('dnsServers')} value={app.dnsServers.join('\n')} onChange={value => setApp({ ...app, dnsServers: value.split('\n') })} />
      </>}
      {tab === 'dnsAdvanced' && <>
        <ToggleField label={t('useSystemHosts')} checked={desk.useSystemHosts} onChange={value => setDesk({ ...desk, useSystemHosts: value })} />
        {app.fakeDns ? <>
          <TextField label="Fake-IP IPv4" value={desk.fakeIpRange} onChange={value => setDesk({ ...desk, fakeIpRange: value })} />
          <TextField label="Fake-IP IPv6" value={desk.fakeIpRange6} onChange={value => setDesk({ ...desk, fakeIpRange6: value })} />
          <TextArea label={t('fakeIpFilter')} value={desk.fakeIpFilter.join('\n')} onChange={value => setDesk({ ...desk, fakeIpFilter: value.split('\n') })} />
          <div className="full"><Button disabled={!data.runtimeStatus.running} onClick={() => void attempt(desktop.flushFakeIp)}>{t('flushFakeIp')}</Button></div>
        </> : <small className="full">{t('dnsFakeInactive')}</small>}
        <TextArea label={t('dnsHosts')} value={hosts} onChange={setHosts} placeholder="example.com = 192.0.2.1" />
        {!validHosts && <p className="form-error full">{t('invalidHosts')}</p>}
      </>}
      {tab === 'dnsCustom' && <><div className="full"><ToggleField label={t('dnsCustom')} checked={desk.customDnsYamlEnabled} onChange={value => setDesk({ ...desk, customDnsYamlEnabled: value })} /></div><YamlField label="DNS YAML" value={desk.customDnsYaml} onChange={value => setDesk({ ...desk, customDnsYaml: value })} /></>}
    </div>
  </FormModal>;
}

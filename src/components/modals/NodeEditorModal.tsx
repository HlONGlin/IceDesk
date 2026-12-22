import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { groupId, protocolLabels, protocols } from '../../lib/profiles';
import { desktop } from '../../lib/tauri';
import { attempt, useWorkspace, type Modal } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import type { DesktopSettings, Protocol, ProxyComposition, ServerProfile } from '../../types/models';
import { Button } from '../ui';
import { GroupPicker } from './GroupPicker';
import { Members } from './Members';
import { FormModal, NumberField, SelectField, Tabs, TextArea, TextField, ToggleField, YamlField, balanceChoices, lines, literals } from './fields';

const extensions: Partial<Record<Protocol, string[]>> = {
  SHADOWSOCKS: ['plugin'], SHADOWSOCKSR: ['protocol', 'protocol-param', 'obfs', 'obfs-param'],
  HYSTERIA: ['up', 'down', 'obfs', 'protocol', 'mport'], HYSTERIA2: ['up', 'down', 'obfs', 'obfs-password', 'mport'],
  TUIC: ['congestion-controller', 'udp-relay-mode', 'reduce-rtt', 'heartbeat-interval'],
  WIREGUARD: ['ip', 'ipv6', 'pre-shared-key', 'reserved', 'mtu', 'keepalive', 'dns', 'allowed-ips'],
  MIERU: ['transport', 'port-range', 'multiplexing'], ANYTLS: ['idle-session-check-interval', 'idle-session-timeout', 'min-idle-session'],
  SUDOKU: ['table-type', 'custom-table', 'http-masks', 'padding-min', 'padding-max', 'enable-pure-downlink'],
};

function blank(protocol: Protocol, settings: DesktopSettings): ServerProfile {
  const options: Record<string, string> = ['HYSTERIA', 'HYSTERIA2'].includes(protocol) ? { up: settings.hysteriaDefaultUp, down: settings.hysteriaDefaultDown } : {};
  return { id: crypto.randomUUID(), name: '', protocol, address: '', port: 443, uuid: '', password: '', alterId: 0, security: ['SHADOWSOCKS', 'SHADOWSOCKSR'].includes(protocol) ? 'aes-256-gcm' : 'auto', flow: '', encryption: 'none', network: 'tcp', headerType: 'none', host: '', path: '', serviceName: '', tls: ['TROJAN', 'HYSTERIA', 'HYSTERIA2', 'TUIC', 'ANYTLS'].includes(protocol) ? 'tls' : 'none', sni: '', alpn: '', fingerprint: ['VMESS', 'VLESS', 'TROJAN'].includes(protocol) ? settings.defaultFingerprint : '', publicKey: '', shortId: '', supportX25519Mlkem768: false, spiderX: '', allowInsecure: false, username: '', protocolOptions: Object.fromEntries(Object.entries(options).filter(([, value]) => value)), uploadBytes: 0, downloadBytes: 0, manuallyAdded: true };
}

export default function NodeEditorModal({ data, route, onClose }: { data: Bootstrap; route: Modal; onClose: () => void }) {
  const { t } = useTranslation();
  const original = data.store.servers.find(node => node.id === route.id);
  const [base, setBase] = useState(original);
  const [node, setNode] = useState(() => {
    if (original) return original;
    const draft = blank(route.protocol ?? 'VMESS', data.desktopSettings);
    if (route.mode === 'custom') draft.customRawYaml = '';
    if (route.mode === 'chain' || route.mode === 'balance') draft.composition = { kind: route.mode === 'chain' ? 'CHAIN' : 'BALANCE', serverIds: route.ids ?? [], strategy: 'ROUND_ROBIN', testUrl: data.appSettings.testUrl, intervalSeconds: 300 };
    const group = useWorkspace.getState().group;
    if (data.store.subscriptions.some(item => item.id === group)) draft.subscriptionId = group;
    else if (data.store.localGroups.some(item => item.id === group)) draft.groupId = group;
    return draft;
  });
  const [tab, setTab] = useState('structured');
  const [yaml, setYaml] = useState('');
  const isManagedOption = (protocol: Protocol, key: string) =>
    (extensions[protocol] ?? []).includes(key) || (protocol === 'WIREGUARD' && key === 'private-key');
  const [options, setOptions] = useState(() => Object.entries(node.protocolOptions).filter(([key]) => !isManagedOption(node.protocol, key)).map(([key, value]) => key + '=' + value).join('\n'));
  const [validating, setValidating] = useState(false);
  const [yamlValid, setYamlValid] = useState<boolean>();
  const validation = useRef(0);
  const custom = node.customRawYaml != null;
  const composition = node.composition;
  const rawTab = tab === 'raw' && !custom && !composition;
  const p = node.protocol;
  const set = <K extends keyof ServerProfile>(key: K, value: ServerProfile[K]) => setNode(old => ({ ...old, [key]: value }));
  const text = (key: keyof ServerProfile & string, secret = false, name: string = key) => <TextField label={t(name)} type={secret ? 'password' : 'text'} value={String(node[key] ?? '')} onChange={value => set(key, value)} />;
  const updateComposed = (change: Partial<ProxyComposition>) => { if (composition) set('composition', { ...composition, ...change }); };
  const extended = extensions[p] ?? [];
  const parsedOptions = lines(options).map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)] as const);
  const optionsValid = parsedOptions.every(([key, value]) => Boolean(key && value && !['type', 'server', 'port', 'name'].includes(key)));
  const structured = () => {
    const mergedOptions: Record<string, string> = {
      ...Object.fromEntries(Object.entries(node.protocolOptions).filter(([key]) => isManagedOption(p, key) || key === 'mode')),
      ...Object.fromEntries(parsedOptions),
    };
    if (p === 'WIREGUARD') {
      const wgPrivateKey = mergedOptions['private-key'] || node.password;
      if (wgPrivateKey) mergedOptions['private-key'] = wgPrivateKey;
      else delete mergedOptions['private-key'];
      return { ...node, password: '', protocolOptions: mergedOptions };
    }
    return { ...node, protocolOptions: mergedOptions };
  };
  const needsUuid = ['VMESS', 'VLESS'].includes(p);
  const needsPassword = ['TROJAN', 'SHADOWSOCKS', 'SHADOWSOCKSR', 'HYSTERIA', 'HYSTERIA2', 'TUIC', 'ANYTLS', 'MIERU', 'SUDOKU'].includes(p);
  const valid = node.name.trim() && (custom ? node.customRawYaml?.trim() : composition ? composition.serverIds.length > 1 && composition.intervalSeconds >= 10 && composition.intervalSeconds <= 86400 : node.address.trim() && node.port >= 1 && node.port <= 65535 && optionsValid && (node.clashConfig || ((!needsUuid || node.uuid.trim()) && (!needsPassword || node.password.trim() || (p === 'TUIC' && node.uuid.trim())) && (p !== 'WIREGUARD' || ((node.password || node.protocolOptions['private-key']) && node.publicKey)) && (node.tls !== 'reality' || node.publicKey))));
  const decode = async () => {
    const decoded = await desktop.nodeFromYaml(yaml);
    return { ...decoded, id: node.id, subscriptionId: node.subscriptionId, groupId: node.groupId, manuallyAdded: node.manuallyAdded };
  };
  const switchTab = async (value: string) => {
    if (value === tab) return;
    setValidating(true);
    try {
      if (value === 'raw') { setYaml(valid ? await desktop.nodeToYaml(structured(), base) : ''); setYamlValid(Boolean(valid)); }
      else if (yaml.trim()) {
        const decoded = await decode();
        setNode(decoded);
        setBase(decoded);
        setOptions(Object.entries(decoded.protocolOptions).filter(([key]) => !isManagedOption(decoded.protocol, key)).map(([key, option]) => key + '=' + option).join('\n'));
      }
      setTab(value);
    } finally { setValidating(false); }
  };
  const changeYaml = (value: string) => {
    setYaml(value);
    setYamlValid(undefined);
    const pending = ++validation.current;
    if (!value.trim()) return;
    setTimeout(() => { if (pending === validation.current) void desktop.nodeFromYaml(value).then(() => { if (pending === validation.current) setYamlValid(true); }).catch(() => { if (pending === validation.current) setYamlValid(false); }); }, 220);
  };
  const save = async () => {
    const draft = rawTab ? await decode() : structured();
    useWorkspace.getState().setStore(await desktop.saveServer(draft, rawTab ? undefined : base));
  };
  return <FormModal title={t(original ? 'edit' : custom ? 'custom' : composition?.kind === 'CHAIN' ? 'chain' : composition ? 'balance' : 'addNode')} onClose={onClose} onSave={save} disabled={validating || (rawTab ? yamlValid !== true : !valid)}>
    {!custom && !composition && <Tabs value={tab} items={ [['structured', t('structured')], ['raw', 'Clash YAML / JSON']] } onChange={value => { if (!validating) void attempt(() => switchTab(value)); }} />}
    <div className="settings-card field-grid">
      {!rawTab && text('name')}
      <GroupPicker store={data.store} value={groupId(node)} onChange={id => setNode(old => ({ ...old, groupId: data.store.localGroups.some(group => group.id === id) ? id : null, subscriptionId: data.store.subscriptions.some(group => group.id === id) ? id : null }))} />
      {rawTab && <><YamlField label="Clash YAML / JSON" value={yaml} onChange={changeYaml} />{yamlValid === false && <p className="form-error full" role="status">{t('invalidNodeYaml')}</p>}</>}
      {custom && <YamlField label="Mihomo YAML" value={node.customRawYaml ?? ''} onChange={value => set('customRawYaml', value)} />}
      {composition && <>
        <Members store={data.store} exclude={node.id} chain={composition.kind === 'CHAIN'} ids={composition.serverIds} onChange={serverIds => updateComposed({ serverIds })} />
        {composition.kind === 'BALANCE' && <><SelectField label={t('strategy')} value={composition.selector ? 'SELECT' : composition.strategy} onChange={strategy => updateComposed(strategy === 'SELECT' ? { selector: true } : { strategy, selector: false })} options={ [...balanceChoices, ['SELECT', 'select']] } />{!composition.selector && <><NumberField label={t('intervalSeconds')} value={composition.intervalSeconds} min={10} max={86400} onChange={intervalSeconds => updateComposed({ intervalSeconds })} /><TextField label={t('testUrl')} value={composition.testUrl} onChange={testUrl => updateComposed({ testUrl })} wide /></>}</>}
      </>}
      {!rawTab && !custom && !composition && <>
        <SelectField label={t('protocol')} value={p} disabled={Boolean(node.clashConfig)} options={protocols.map(key => [key, protocolLabels[key]])} onChange={protocol => setNode({ ...blank(protocol, data.desktopSettings), id: node.id, name: node.name, address: node.address, port: node.port, groupId: node.groupId, subscriptionId: node.subscriptionId })} />
        {text('address')}<NumberField label={t('port')} value={node.port} min={1} max={65535} onChange={value => set('port', value)} />
        {['HTTP', 'SOCKS', 'MIERU'].includes(p) && text('username')}
        {(needsUuid || p === 'TUIC') && text('uuid', true, 'UUID')}
        {p === 'WIREGUARD' && <>
          <TextField
            label={t('privateKey')}
            type="password"
            value={node.protocolOptions['private-key'] ?? node.password ?? ''}
            onChange={value => setNode(old => {
              const nextOptions = { ...old.protocolOptions };
              if (value) nextOptions['private-key'] = value;
              else delete nextOptions['private-key'];
              return { ...old, password: '', protocolOptions: nextOptions };
            })}
          />
          {text('publicKey')}
        </>}
        {(needsPassword || ['HTTP', 'SOCKS'].includes(p)) && text('password', true, p === 'TUIC' ? 'tokenOrPassword' : 'password')}
        {['VMESS', 'SHADOWSOCKS', 'SHADOWSOCKSR'].includes(p) && text('security', false, 'cipher')}
        {p === 'VLESS' && <>{text('flow')}{text('encryption')}</>}
        {['VMESS', 'VLESS', 'TROJAN'].includes(p) && <>
          <SelectField label={t('transport')} value={node.network} options={literals([...new Set(['tcp', 'ws', 'grpc', 'httpupgrade', 'xhttp', node.network])])} onChange={value => set('network', value)} />
          {['ws', 'httpupgrade', 'xhttp'].includes(node.network) && <>{text('host')}{text('path')}</>}
          {node.network === 'grpc' && text('serviceName')}
          {node.network === 'xhttp' && <TextField label="XHTTP mode" value={node.protocolOptions.mode ?? ''} onChange={value => set('protocolOptions', { ...node.protocolOptions, mode: value })} />}
        </>}
        {['VMESS', 'VLESS', 'HTTP', 'SOCKS'].includes(p) && <SelectField label="TLS" value={node.tls} options={literals(p === 'VLESS' || p === 'VMESS' ? ['none', 'tls', 'reality'] : ['none', 'tls'])} onChange={value => set('tls', value)} />}
        {node.tls !== 'none' && <>{text('sni', false, 'SNI')}{text('alpn', false, 'ALPN')}{text('fingerprint')}<ToggleField label={t('allowInsecure')} checked={node.allowInsecure} onChange={value => set('allowInsecure', value)} /></>}
        {node.tls === 'reality' && <>{text('publicKey')}{text('shortId')}{text('spiderX', false, 'spiderX')}<ToggleField label="X25519MLKEM768" checked={node.supportX25519Mlkem768} onChange={value => set('supportX25519Mlkem768', value)} /></>}
        {extended.map(key => <TextField key={key} label={key} type={key.includes('password') || key.includes('shared-key') ? 'password' : 'text'} value={node.protocolOptions[key] ?? ''} onChange={value => set('protocolOptions', Object.fromEntries(Object.entries({ ...node.protocolOptions, [key]: value }).filter(([, option]) => option !== '')))} />)}
        <TextArea label={t('protocolOptions')} value={options} onChange={setOptions} rows={3} placeholder="key=value" />
        {!optionsValid && <p className="form-error full">{t('invalidOptions')}</p>}
      </>}
    </div>
  </FormModal>;
}

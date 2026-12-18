import type { GroupSort, LatencyKind, Protocol, ServerProfile, ServerStore } from '../types/models';

export const protocols: Protocol[] = ['VMESS', 'VLESS', 'TROJAN', 'SHADOWSOCKS', 'HYSTERIA', 'HYSTERIA2', 'TUIC', 'WIREGUARD', 'SHADOWSOCKSR', 'HTTP', 'SOCKS', 'MIERU', 'ANYTLS', 'SUDOKU', 'SHADOWTLS', 'SNELL', 'SSH', 'MASQUE'];
export const protocolLabels: Record<Protocol, string> = { VMESS: 'VMess', VLESS: 'VLESS', TROJAN: 'Trojan', SHADOWSOCKS: 'SS', HYSTERIA: 'Hysteria', HYSTERIA2: 'Hysteria2', TUIC: 'TUIC', WIREGUARD: 'WireGuard', SHADOWSOCKSR: 'SSR', HTTP: 'HTTP', SOCKS: 'SOCKS5', MIERU: 'Mieru', ANYTLS: 'AnyTLS', SUDOKU: 'Sudoku', SHADOWTLS: 'ShadowTLS', SNELL: 'Snell', SSH: 'SSH', MASQUE: 'MASQUE' };

export function groupsInOrder(store: Pick<ServerStore, 'localGroups' | 'subscriptions' | 'groupOrder'>) {
  const groups = [...store.localGroups.map(item => ({ ...item, subscription: false as const })), ...store.subscriptions.map(item => ({ ...item, subscription: true as const }))];
  const order = new Map(store.groupOrder.map((id, index) => [id, index]));
  return groups.sort((a, b) => (order.get(a.id) ?? Infinity) - (order.get(b.id) ?? Infinity));
}
type ProfileLists = Pick<ServerStore, 'localGroups' | 'subscriptions' | 'servers'>;

export function groupNames(store: Omit<ProfileLists, 'servers'>) { return new Map([...store.localGroups, ...store.subscriptions].map(item => [item.id, item.name])); }
export function groupId(node: ServerProfile) { return node.subscriptionId ?? node.groupId ?? ''; }
export function showProtocol(node: ServerProfile) { return node.composition?.kind ?? (node.customRawYaml ? 'YAML' : protocolLabels[node.protocol]); }
export function latencyOrder(value: number | null | undefined) { return value == null ? Number.MAX_SAFE_INTEGER : value < 0 ? Number.MAX_SAFE_INTEGER - 1 : value; }

export function profileLatencyKind(node: ServerProfile): LatencyKind {
  return node.lastLatencyKind ?? (node.latencyMs == null && node.udpLatencyMs != null ? 'udp' : 'tcp');
}

export function profileLatencyOrder(node: ServerProfile) {
  return latencyOrder(profileLatencyKind(node) === 'udp' ? node.udpLatencyMs : node.latencyMs);
}

const compareNames = new Intl.Collator(undefined, { numeric: true }).compare;

export function visibleProfiles(store: ProfileLists, group: string, search: string, sort: GroupSort) {
  const term = search.trim().toLowerCase();
  if (!group && !term && sort === 'ORIGINAL') return store.servers;
  const names = term ? groupNames(store) : undefined;
  const nodes: ServerProfile[] = [];
  for (const node of store.servers) {
    const nodeGroup = groupId(node);
    if (group && nodeGroup !== group) continue;
    if (term) {
      const groupName = names?.get(nodeGroup) ?? '';
      const matched =
        node.name.toLowerCase().includes(term)
        || node.address.toLowerCase().includes(term)
        || node.protocol.toLowerCase().includes(term)
        || showProtocol(node).toLowerCase().includes(term)
        || (groupName !== '' && groupName.toLowerCase().includes(term));
      if (!matched) continue;
    }
    nodes.push(node);
  }
  if (sort === 'NAME') nodes.sort((a, b) => compareNames(a.name, b.name));
  if (sort === 'LATENCY') nodes.sort((a, b) => profileLatencyOrder(a) - profileLatencyOrder(b));
  return nodes;
}

export const columnIds = ['row', 'protocol', 'alias', 'address', 'port', 'transport', 'security', 'group', 'latency', 'speed', 'exitIp', 'today', 'total'];
const defaultColumns = columnIds.filter(id => !['transport', 'security', 'group', 'exitIp', 'today', 'total'].includes(id));

export function visibleProfileColumns(configured?: string[]) {
  if (!configured?.length) return defaultColumns;
  return [...new Set(configured.map(id => id === 'udpLatency' ? 'latency' : id))];
}

export function reorder(ids: string[], selected: string[], direction: 'top' | 'up' | 'down' | 'bottom') {
  const copy = [...ids];
  const chosen = new Set(selected);
  if (direction === 'top' || direction === 'bottom') return copy.sort((a, b) => (Number(chosen.has(b)) - Number(chosen.has(a))) * (direction === 'top' ? 1 : -1));
  const indexes = copy.map((_, index) => index);
  if (direction === 'down') indexes.reverse();
  for (const index of indexes) {
    const neighbor = index + (direction === 'up' ? -1 : 1);
    const id = copy[index];
    const target = copy[neighbor];
    if (id && target && chosen.has(id) && !chosen.has(target)) { copy[index] = target; copy[neighbor] = id; }
  }
  return copy;
}

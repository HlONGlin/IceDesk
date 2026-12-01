export function bytes(value = 0) {
  if (value < 1024) return value + ' B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exponent = Math.min(units.length - 1, Math.floor(Math.log(value) / Math.log(1024)));
  const scaled = value / 1024 ** exponent;
  return scaled.toLocaleString(undefined, { maximumFractionDigits: scaled < 10 ? 1 : 0 }) + ' ' + units[exponent];
}

export function latencyTone(ms: number | null | undefined) {
  if (ms == null) return 'muted';
  if (ms < 0 || ms > 150) return 'error';
  return ms <= 50 ? 'success' : 'warning';
}

export function hostPort(host: string, port: number) {
  return (host.includes(':') ? '[' + host + ']' : host) + ':' + port;
}

export function dateTime(value: number | undefined) { return value ? new Date(value).toLocaleString() : '—'; }

export function safeHost(input: string) {
  try { return new URL(input).hostname; } catch { return '—'; }
}

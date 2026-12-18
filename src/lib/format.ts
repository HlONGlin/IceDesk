const byteUnits = ['B', 'KB', 'MB', 'GB', 'TB'] as const;
const fmtInt = new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 });
const fmtOneDecimal = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
const fmtDateTime = new Intl.DateTimeFormat(undefined, {
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
});

export function bytes(value = 0) {
  if (value < 1024) return value + ' B';
  const exponent = Math.min(byteUnits.length - 1, Math.floor(Math.log(value) / Math.log(1024)));
  const scaled = value / 1024 ** exponent;
  return (scaled < 10 ? fmtOneDecimal : fmtInt).format(scaled) + ' ' + byteUnits[exponent];
}

export function latencyTone(ms: number | null | undefined) {
  if (ms == null) return 'muted';
  if (ms < 0 || ms > 150) return 'error';
  return ms <= 50 ? 'success' : 'warning';
}

export function hostPort(host: string, port: number) {
  return (host.includes(':') ? '[' + host + ']' : host) + ':' + port;
}

export function dateTime(value: number | undefined) {
  return value ? fmtDateTime.format(value) : '—';
}

export function safeHost(input: string) {
  try { return new URL(input).hostname; } catch { return '—'; }
}

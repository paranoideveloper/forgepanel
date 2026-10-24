/**
 * Address helpers shared by the proxy data path and the exporters.
 * `hostPort` mirrors Go `export.hostPort` so links bracket IPv6 identically.
 */

export function isDomain(address: string): boolean {
  if (!address) return false;
  return /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(address);
}

export function isIPv4(address: string): boolean {
  return /^(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\/(?:[0-9]|[1-2][0-9]|3[0-2]))?$/.test(address);
}

/** True for a bracketed IPv6 literal, e.g. `[2606:4700::1]` — the form used in links. */
export function isIPv6(address: string): boolean {
  return /^\[[0-9a-fA-F:.]+\](?:\/\d{1,3})?$/.test(address) && address.includes(':');
}

/** Go `export.hostPort`: bracket a bare IPv6 literal, leave everything else alone. */
export function hostPort(addr: string, port: number): string {
  if (addr.includes(':') && !addr.startsWith('[')) return `[${addr}]:${port}`;
  return `${addr}:${port}`;
}

/** Split `host:port`, `[v6]:port`, `host` or `[v6]`. `brackets` keeps the `[]` on IPv6. */
export function parseHostPort(input: string, brackets = false): { host: string; port: number } {
  const m = input.match(/^(?:\[(?<ipv6>.+?)\]|(?<host>[^:]+))(?::(?<port>\d+))?$/);
  if (!m || !m.groups) return { host: '', port: 0 };
  const { ipv6, host: plain, port } = m.groups;
  let host = ipv6 ?? plain ?? '';
  if (brackets && ipv6) host = `[${ipv6}]`;
  return { host, port: port ? Number(port) : 0 };
}

/**
 * Map an IPv4 address into a NAT64 prefix, producing the IPv6 literal a Worker
 * can `connect()` to when the direct IPv4 path is blocked. `prefix` is a
 * bracketed /64 such as `[2602:fc59:b0:64::]`.
 *
 * Returns null for a malformed input rather than throwing, so the caller can
 * fall through to the next strategy instead of killing the tunnel.
 */
export function toNAT64(ipv4: string, prefix: string): string | null {
  const parts = ipv4.split('.');
  if (parts.length !== 4) return null;
  const hex: string[] = [];
  for (const p of parts) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    hex.push(n.toString(16).padStart(2, '0'));
  }
  const m = prefix.match(/^\[([0-9A-Fa-f:]+)\]$/);
  if (!m) return null;
  return `[${m[1]}${hex[0]}${hex[1]}:${hex[2]}${hex[3]}]`;
}

/**
 * The form `connect()` needs for an IPv6 literal. The runtime joins hostname and
 * port into "host:port", so a bare "2001:db8::1" is unparseable and the dial
 * fails silently; "[2001:db8::1]" works (it is what the NAT64 path has always
 * passed). IPv4, domains and already-bracketed literals are returned unchanged.
 */
export function dialHost(host: string): string {
  return host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
}

/**
 * A dotted-quad IPv4 literal as an unsigned 32-bit integer, or null. No prefix
 * suffix and no shorthand: this is for judging an address, where reading
 * `10.1` as an IP would be a guess.
 */
export function ipv4ToInt(address: string): number | null {
  const parts = address.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    n = n * 256 + Number(p);
  }
  return n;
}

/**
 * An IPv6 literal as its eight 16-bit groups, or null. Takes the bracketed link
 * form, `::` compression, a dotted IPv4 tail (`::ffff:192.0.2.1`) and a zone
 * suffix (`fe80::1%eth0`, judged without the zone).
 */
export function ipv6ToGroups(address: string): number[] | null {
  let s = address.startsWith('[') && address.endsWith(']') ? address.slice(1, -1) : address;
  const zone = s.indexOf('%');
  if (zone >= 0) s = s.slice(0, zone);
  if (!s.includes(':')) return null;

  const lastColon = s.lastIndexOf(':');
  const tail = s.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = ipv4ToInt(tail);
    if (v4 === null) return null;
    s = `${s.slice(0, lastColon + 1)}${(v4 >>> 16).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }

  const halves = s.split('::');
  if (halves.length > 2) return null;
  const groups = (h: string): number[] | null => {
    if (h === '') return [];
    const out: number[] = [];
    for (const g of h.split(':')) {
      if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const head = groups(halves[0]);
  if (!head) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const rest = groups(halves[1]);
  if (!rest || head.length + rest.length > 7) return null;
  return [...head, ...new Array<number>(8 - head.length - rest.length).fill(0), ...rest];
}

/** The IPv4 inside an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`), or null. */
export function mappedIPv4(groups: number[]): number | null {
  for (let i = 0; i < 5; i++) if (groups[i] !== 0) return null;
  if (groups[5] !== 0xffff) return null;
  return groups[6] * 0x10000 + groups[7];
}

/** `a.b.c.d/n` as [base, bits]. For constant tables: a malformed entry throws. */
export function cidr4(cidr: string): [number, number] {
  const [base, bits] = cidr.split('/');
  const n = ipv4ToInt(base);
  if (n === null || !/^\d{1,2}$/.test(bits) || Number(bits) > 32) throw new Error(`bad IPv4 CIDR ${cidr}`);
  return [n, Number(bits)];
}

/** `v6::/n` as [groups, bits]. For constant tables: a malformed entry throws. */
export function cidr6(cidr: string): [number[], number] {
  const [base, bits] = cidr.split('/');
  const g = ipv6ToGroups(base);
  if (!g || !/^\d{1,3}$/.test(bits) || Number(bits) > 128) throw new Error(`bad IPv6 CIDR ${cidr}`);
  return [g, Number(bits)];
}

export function inCidr4(ip: number, [base, bits]: [number, number]): boolean {
  if (bits === 0) return true;
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return ((ip & mask) >>> 0) === ((base & mask) >>> 0);
}

export function inCidr6(groups: number[], [base, bits]: [number[], number]): boolean {
  for (let i = 0, left = bits; i < 8 && left > 0; i++, left -= 16) {
    const mask = left >= 16 ? 0xffff : (0xffff << (16 - left)) & 0xffff;
    if ((groups[i] & mask) !== (base[i] & mask)) return false;
  }
  return true;
}

/** Randomly upper-case letters of a hostname — a cheap SNI-casing jitter. */
export function randomUpperCase(s: string): string {
  let out = '';
  for (const ch of s) out += Math.random() < 0.5 ? ch.toUpperCase() : ch;
  return out;
}

const CHARSET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

/** Cryptographically random alphanumeric string of length in [min, max]. */
export function randomString(min: number, max: number): string {
  const len = min + Math.floor(Math.random() * (max - min + 1));
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  let out = '';
  for (let i = 0; i < len; i++) out += CHARSET[bytes[i] % CHARSET.length];
  return out;
}

export function isValidUUID(uuid: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(uuid);
}

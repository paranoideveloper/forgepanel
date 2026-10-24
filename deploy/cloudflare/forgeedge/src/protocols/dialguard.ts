/**
 * The outbound-target guard: destinations the Worker refuses to dial at all.
 *
 * Two kinds, both refused before any socket is opened:
 *
 *   mail     — port 25 always. An edge that relays SMTP is a spam relay, and a
 *              Cloudflare account flagged for that is every user's access gone.
 *              465/587 (mail submission) only when the operator turns
 *              `blockMailSubmission` on: those carry authenticated mail from
 *              real clients, so blocking them is a choice, not a default.
 *   internal — literals that are not on the public internet: unspecified,
 *              loopback, RFC 1918, CGNAT, link-local, multicast, reserved, and
 *              the same inside IPv6 (IPv4-mapped, NAT64-embedded) or spelled as
 *              a number (`2130706433`, `0x7f.1`).
 *
 * Only literals are judged. A domain is dialled as asked: resolving it here would
 * cost a DoH round trip on every connection. Pure — no sockets — so every range
 * is unit-testable.
 */

import { ipv4ToInt, ipv6ToGroups, mappedIPv4, cidr4, cidr6, inCidr4, inCidr6 } from '../common/net';

export interface DialGuardOptions {
  /** Also refuse 465 and 587. */
  blockMailSubmission?: boolean;
  /** The configured NAT64 /96s: a literal inside one is judged by the IPv4 it carries. */
  nat64Prefixes?: string[];
}

export type DialVerdict = { ok: true } | { ok: false; reason: string };

const OK: DialVerdict = { ok: true };

const INTERNAL_V4: [number, number, string][] = ([
  ['0.0.0.0/8', 'unspecified'],
  ['10.0.0.0/8', 'private'],
  ['100.64.0.0/10', 'carrier-grade NAT'],
  ['127.0.0.0/8', 'loopback'],
  ['169.254.0.0/16', 'link-local'],
  ['172.16.0.0/12', 'private'],
  ['192.168.0.0/16', 'private'],
  ['224.0.0.0/4', 'multicast'],
  ['240.0.0.0/4', 'reserved'],
] as const).map(([c, why]) => [...cidr4(c), why]);

const INTERNAL_V6: [number[], number, string][] = ([
  ['::/128', 'unspecified'],
  ['::1/128', 'loopback'],
  ['fc00::/7', 'unique-local'],
  ['fe80::/10', 'link-local'],
  ['ff00::/8', 'multicast'],
] as const).map(([c, why]) => [...cidr6(c), why]);

/** IPv6 ranges whose last 32 bits ARE an IPv4 address: judge that address. */
const EMBEDS_V4 = [
  cidr6('64:ff9b::/96'), // the well-known NAT64 prefix
  cidr6('::/96'),        // IPv4-compatible (deprecated, still parsed by stacks)
];

function internalV4(ip: number): string | null {
  for (const [base, bits, why] of INTERNAL_V4) if (inCidr4(ip, [base, bits])) return why;
  return null;
}

/**
 * A host the resolver may read as an IPv4 number although it is not a dotted
 * quad: `2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1`. The URL standard's host
 * parser and the classic inet_aton both do. A real DNS name never ends in a
 * numeric label, so reading these as addresses cannot catch a real site.
 */
function numericIPv4(host: string): number | null {
  const parts = host.split('.');
  if (parts[parts.length - 1] === '') parts.pop();
  if (parts.length === 0 || parts.length > 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (/^0x[0-9a-f]*$/i.test(p)) nums.push(p.length === 2 ? 0 : parseInt(p.slice(2), 16));
    else if (/^0[0-7]+$/.test(p)) nums.push(parseInt(p, 8));
    else if (/^(?:0|[1-9]\d*)$/.test(p)) nums.push(Number(p));
    else return null;
  }
  const last = nums.pop()!;
  if (nums.some((n) => n > 255) || last >= 256 ** (4 - nums.length)) return null;
  return nums.reduce((acc, n, i) => acc + n * 256 ** (3 - i), last);
}

function internalV6(groups: number[], nat64Prefixes: readonly string[]): string | null {
  for (const [base, bits, why] of INTERNAL_V6) if (inCidr6(groups, [base, bits])) return why;
  const embedded = mappedIPv4(groups) ?? (
    EMBEDS_V4.some((c) => inCidr6(groups, c)) || nat64Prefixes.some((p) => inNAT64(groups, p))
      ? groups[6] * 0x10000 + groups[7]
      : null
  );
  return embedded === null ? null : internalV4(embedded);
}

/** Inside a configured `[prefix::]` NAT64 /96 (the form toNAT64 writes into). */
function inNAT64(groups: number[], prefix: string): boolean {
  const p = ipv6ToGroups(prefix);
  return p !== null && inCidr6(groups, [p, 96]);
}

/**
 * Whether the Worker may dial `address:port`. Judge the address the client asked
 * for, before any proxyIP/NAT64 rewrite; the rewritten NAT64 literals carry a
 * public IPv4 by construction and pass.
 */
export function dialGuard(address: string, port: number, opts: DialGuardOptions = {}): DialVerdict {
  if (!Number.isInteger(port) || port < 1 || port > 65535) return { ok: false, reason: `invalid port ${port}` };
  if (port === 25) return { ok: false, reason: 'port 25 (SMTP)' };
  if (opts.blockMailSubmission && (port === 465 || port === 587)) {
    return { ok: false, reason: `port ${port} (mail submission)` };
  }

  const host = address.toLowerCase().replace(/\.$/, '');
  if (host === 'localhost' || host.endsWith('.localhost')) return { ok: false, reason: 'loopback name' };

  const v6 = ipv6ToGroups(host);
  if (v6) {
    const why = internalV6(v6, opts.nat64Prefixes ?? []);
    return why ? { ok: false, reason: `${why} address` } : OK;
  }
  // Both readings of a dotted quad with leading zeros (`010` as 10 and as 8):
  // which one the runtime's resolver takes is not ours to know.
  for (const v4 of [ipv4ToInt(host), numericIPv4(host)]) {
    const why = v4 === null ? null : internalV4(v4);
    if (why) return { ok: false, reason: `${why} address` };
  }
  return OK;
}

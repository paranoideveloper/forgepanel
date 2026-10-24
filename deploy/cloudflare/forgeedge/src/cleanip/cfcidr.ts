/**
 * Cloudflare's address ranges: a random clean-IP generator over the edge ranges,
 * and the membership test the data path uses to spot a Cloudflare destination.
 *
 * The built-in seed HOSTNAMES (list.ts) are great until an ISP blocks that exact
 * set. Cloudflare is anycast, so ANY address in its ranges routes to the same
 * edge that fronts the Worker — which means we can mint fresh literal IPs on
 * every refresh. A blocklist of yesterday's hostnames does nothing against a
 * literal picked at random from a /13 today. This is edgetunnel's "CF优选" trick.
 */

import { ipv4ToInt, ipv6ToGroups, mappedIPv4, cidr4, cidr6, inCidr4, inCidr6 } from '../common/net';

/**
 * The Cloudflare ranges that actually serve HTTP(S) at the edge, so a random pick
 * lands on a live front more often than not. Cloudflare announces many more
 * ranges (https://www.cloudflare.com/ips-v4), but most are not HTTP edges — a
 * random IP from the full set is dead ~all the time (measured 0/6), whereas these
 * hit ~40-50% and serve `*.workers.dev` too. `188.114.96.0/20` is included first
 * because it is the range that stays reachable from Iran on the alt CF ports.
 */
export const CLOUDFLARE_CIDRS = [
  '188.114.96.0/20',
  '104.16.0.0/13',
  '104.24.0.0/14',
  '162.159.0.0/16',
  '172.64.0.0/13',
];

function intToIP(n: number): string {
  return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff].join('.');
}

/** A uniform 32-bit value from the platform CSPRNG. */
function rand32(): number {
  const b = new Uint32Array(1);
  crypto.getRandomValues(b);
  return b[0] >>> 0;
}

/** A random address inside `cidr`, avoiding the network and broadcast hosts. */
export function randomIPInCIDR(cidr: string): string {
  const [base, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr);
  const hostBits = 32 - bits;
  const network = (ipv4ToInt(base) ?? 0) & (hostBits === 32 ? 0 : (0xffffffff << hostBits) >>> 0);
  // Host part in [1, 2^hostBits - 2] so we never emit the .0 or all-ones host.
  const span = hostBits >= 31 ? 0xfffffffe : (1 << hostBits) - 2;
  const host = span <= 0 ? 0 : (rand32() % span) + 1;
  return intToIP((network + host) >>> 0);
}

/**
 * `count` distinct random Cloudflare edge IPs, spread across the ranges. Returns
 * fewer only if `count` exceeds what de-duplication can supply (never realistic).
 */
export function randomCloudflareIPs(count: number): string[] {
  const out = new Set<string>();
  let guard = 0;
  while (out.size < count && guard < count * 20) {
    guard++;
    const cidr = CLOUDFLARE_CIDRS[rand32() % CLOUDFLARE_CIDRS.length];
    out.add(randomIPInCIDR(cidr));
  }
  return [...out];
}

/**
 * Every range Cloudflare announces (cloudflare.com/ips-v4 and /ips-v6). The list
 * above is the HTTP-edge subset, for minting IPs that serve; this one is for
 * MEMBERSHIP. A Worker's connect() to any of these is refused, so a destination
 * in them is known to fail before it is dialled.
 */
const CLOUDFLARE_V4 = [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
  '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
  '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
  '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
].map(cidr4);
const CLOUDFLARE_V6 = [
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
  '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
].map(cidr6);

/** True for an IPv4 or IPv6 literal (bracketed or not, IPv4-mapped too) inside Cloudflare's ranges. */
export function isCloudflareIP(address: string): boolean {
  let v4 = ipv4ToInt(address);
  if (v4 === null) {
    const v6 = ipv6ToGroups(address);
    if (!v6) return false;
    v4 = mappedIPv4(v6);
    if (v4 === null) return CLOUDFLARE_V6.some((c) => inCidr6(v6, c));
  }
  const ip = v4;
  return CLOUDFLARE_V4.some((c) => inCidr4(ip, c));
}

/**
 * Why a destination cannot work as a direct dial from a Worker, or null when it
 * might. Only what is knowable without DNS: the Worker's own names (a dial back
 * into itself is a loop the runtime refuses), the two Cloudflare-only suffixes,
 * and literals inside the ranges. A name that merely resolves to Cloudflare is
 * not caught here; it still falls back through the failed-dial path.
 */
export function classifyCF(address: string, workerHosts: readonly string[] = []): string | null {
  const host = address.toLowerCase().replace(/\.$/, '');
  if (workerHosts.some((h) => h && h.toLowerCase() === host)) return 'the worker itself';
  if (host === 'workers.dev' || host.endsWith('.workers.dev')) return 'workers.dev';
  if (host === 'pages.dev' || host.endsWith('.pages.dev')) return 'pages.dev';
  return isCloudflareIP(host) ? 'a cloudflare range' : null;
}

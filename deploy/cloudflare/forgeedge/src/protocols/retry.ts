/**
 * Outbound retry POLICY, kept free of `cloudflare:sockets`.
 *
 * A Cloudflare Worker cannot reach every destination directly: Cloudflare's own
 * IP ranges are unreachable from a Worker, and some hosts refuse a Cloudflare
 * source address. Two escape hatches, both operator-configurable:
 *
 *   proxyip — retry through a relay host that terminates TCP for us.
 *   nat64   — resolve the destination to IPv4 and rewrite it into a NAT64 /64,
 *             so the Worker dials an IPv6 literal a public NAT64 gateway
 *             translates back.
 *
 * This file is deliberately import-clean: choosing the retry target is pure
 * policy, and pure policy is what the unit tests can exercise without workerd.
 * The socket work lives in outbound.ts.
 */

import { parseHostPort, toNAT64, isIPv4 } from '../common/net';
import { resolveIPv4 } from '../dns/resolve';
import { dialGuard } from './dialguard';
import type { ProxyIPMode } from '../config/schema';
import type { ProxyLink } from '../edge/chain';

export interface OutboundOptions {
  proxyIPMode: ProxyIPMode;
  proxyIPs: string[];
  nat64Prefixes: string[];
  dohUpstream: string;
  /** The names this Worker answers on; a destination equal to one is a loop. */
  workerHosts?: string[];
  /** Refuse 465/587 too, not only 25 (see dialguard.ts). */
  blockMailSubmission?: boolean;
  /** The operator's upstream proxy: every first dial goes through it (exit.ts). */
  exit?: ProxyLink | null;
}

export interface RetryTarget { address: string; port: number }

/**
 * Cap on how many candidates the caller will walk. A single Worker→dest attempt
 * that gets blackholed costs one first-byte deadline (see outbound.ts), so an
 * uncapped list of dead NAT64 gateways could add up to a long stall. Eight is
 * enough to cover several IPs × several prefixes while bounding the worst case.
 */
export const MAX_RETRY_CANDIDATES = 8;

/**
 * Every retry destination to try, in preference order, for the configured
 * escape hatch. An empty array is a real answer: it means there is no fallback
 * and the caller must close the connection with an error rather than silently
 * connecting somewhere else.
 *
 * Every candidate passes the same dial guard as the direct path: a relay on
 * port 25 or a private literal is dropped, and so is a resolved IPv4 that is
 * not public — mapped into a NAT64 prefix it would reach the gateway's own
 * network, not the internet.
 *
 * NAT64 is the pure-in-Worker escape from the CF→CF refusal: no relay host, no
 * server of ours — the Worker dials an IPv6 literal that a PUBLIC NAT64 gateway
 * translates back to the real IPv4. Public gateways are unreliable and their
 * health depends on the Worker's own edge location, so rather than bet on one
 * "best" prefix we fan the destination across ALL prefixes (and all resolved
 * IPs) and let the caller race them, keeping whichever answers first. A dead
 * gateway costs only one short deadline; a live one wins.
 */
export async function retryTargets(
  address: string,
  port: number,
  opts: OutboundOptions,
): Promise<RetryTarget[]> {
  if (opts.proxyIPMode === 'proxyip') {
    const out: RetryTarget[] = [];
    for (const raw of opts.proxyIPs) {
      const { host, port: p } = parseHostPort(raw, true);
      const t = { address: host || address, port: p || port };
      if (dialGuard(t.address, t.port, opts).ok) out.push(t);
    }
    return out.slice(0, MAX_RETRY_CANDIDATES);
  }

  if (opts.proxyIPMode === 'nat64') {
    if (opts.nat64Prefixes.length === 0) return [];
    const v4s = (isIPv4(address) ? [address] : await resolveIPv4(address, opts.dohUpstream))
      .filter((ip) => dialGuard(ip, port, opts).ok);
    if (v4s.length === 0) return [];
    const out: RetryTarget[] = [];
    // Prefix-major: try the primary IP through every gateway before moving to a
    // secondary IP, so the fastest live gateway is reached with minimal walking.
    for (const v4 of v4s) {
      for (const prefix of opts.nat64Prefixes) {
        const mapped = toNAT64(v4, prefix);
        if (mapped) out.push({ address: mapped, port });
      }
    }
    return out.slice(0, MAX_RETRY_CANDIDATES);
  }

  return [];
}

/**
 * Whether a relay race is configured at all, decided without resolving
 * anything. With none, a destination is dialled directly whatever it is.
 */
export function hasRelay(opts: OutboundOptions): boolean {
  if (opts.proxyIPMode === 'proxyip') return opts.proxyIPs.length > 0;
  if (opts.proxyIPMode === 'nat64') return opts.nat64Prefixes.length > 0;
  return false;
}

/**
 * Backward-compatible single-target helper: the first candidate, or null.
 * Retained for callers and tests that only need one destination.
 */
export async function retryTarget(
  address: string,
  port: number,
  opts: OutboundOptions,
): Promise<RetryTarget | null> {
  const targets = await retryTargets(address, port, opts);
  return targets.length > 0 ? targets[0] : null;
}

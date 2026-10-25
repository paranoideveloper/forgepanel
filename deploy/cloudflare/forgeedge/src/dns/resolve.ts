/**
 * DNS-over-HTTPS lookups used by the outbound path and the config builder.
 *
 * Answers are kept per isolate (G25): a bounded LRU keyed by name, type and
 * upstream, each answer for its own TTL clamped to [30 s, 30 min], an empty one
 * for the floor. Every NAT64 retry and every subscription render used to cost a
 * DoH subrequest, and the free plan caps those per invocation. Two lookups of
 * the same name at once share one request. Memory only, never KV.
 *
 * Not cached: the clients' own DNS (the UDP relay in protocols/udpdns.ts and the
 * DoH pass-through in dns/doh.ts). That is live DNS for someone else.
 */

interface DohAnswer { type: number; data: string; TTL?: number }
interface DohResponse { Answer?: DohAnswer[] }

const DEFAULT_DOH = 'https://cloudflare-dns.com/dns-query';

/** Entries kept; past this the least recently used goes. */
export const CACHE_MAX = 2048;
export const TTL_FLOOR_S = 30;
export const TTL_CEIL_S = 30 * 60;

const cache = new Map<string, { value: string[]; expires: number }>();
const pending = new Map<string, Promise<string[]>>();

/** Test seam: forget every cached answer. */
export function resetDnsCache(): void {
  cache.clear();
  pending.clear();
}

async function lookup(name: string, type: 'A' | 'AAAA', base: string): Promise<{ value: string[]; ttl: number } | null> {
  const url = `${base}?name=${encodeURIComponent(name)}&type=${type}`;
  const res = await fetch(url, { headers: { accept: 'application/dns-json' } });
  if (!res.ok) return null; // an upstream hiccup is not an answer worth keeping
  const data = (await res.json()) as DohResponse;
  const want = type === 'A' ? 1 : 28;
  const answers = (data.Answer ?? []).filter((a) => a.type === want);
  const ttls = answers.map((a) => a.TTL).filter((t): t is number => typeof t === 'number' && t >= 0);
  const ttl = ttls.length ? Math.min(...ttls) : TTL_FLOOR_S;
  return { value: answers.map((a) => a.data), ttl: Math.min(TTL_CEIL_S, Math.max(TTL_FLOOR_S, ttl)) };
}

async function query(name: string, type: 'A' | 'AAAA', upstream: string): Promise<string[]> {
  const base = upstream || DEFAULT_DOH;
  const key = `${name.toLowerCase().replace(/\.$/, '')}|${type}|${base}`;
  const hit = cache.get(key);
  if (hit) {
    cache.delete(key);
    if (hit.expires > Date.now()) {
      cache.set(key, hit); // most recently used goes to the back
      return hit.value;
    }
  }
  const inFlight = pending.get(key);
  if (inFlight) return inFlight;

  const p = (async () => {
    const got = await lookup(name, type, base);
    if (!got) return [];
    cache.set(key, { value: got.value, expires: Date.now() + got.ttl * 1000 });
    while (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value!);
    return got.value;
  })().finally(() => pending.delete(key));
  pending.set(key, p);
  return p;
}

export async function resolveIPv4(name: string, upstream = DEFAULT_DOH): Promise<string[]> {
  try { return await query(name, 'A', upstream); } catch { return []; }
}

export async function resolveIPv6(name: string, upstream = DEFAULT_DOH): Promise<string[]> {
  try { return await query(name, 'AAAA', upstream); } catch { return []; }
}

export async function resolveDNS(
  name: string, onlyIPv4 = false, upstream = DEFAULT_DOH,
): Promise<{ ipv4: string[]; ipv6: string[] }> {
  const [ipv4, ipv6] = await Promise.all([
    resolveIPv4(name, upstream),
    onlyIPv4 ? Promise.resolve([] as string[]) : resolveIPv6(name, upstream),
  ]);
  return { ipv4, ipv6 };
}

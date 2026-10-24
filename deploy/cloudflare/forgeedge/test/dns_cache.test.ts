/**
 * The DoH resolver's per-isolate cache (G25): one request per name and type
 * while its TTL lasts, clamped to [30 s, 30 min]; empty answers kept for the
 * floor; failures not kept; least recently used evicted past 2048; concurrent
 * lookups shared; A and AAAA asked at the same time.
 */

import { afterEach, beforeEach, describe, expect, setSystemTime, test } from 'bun:test';
import { resolveIPv4, resolveIPv6, resolveDNS, resetDnsCache, CACHE_MAX } from '../src/dns/resolve';

const realFetch = globalThis.fetch;
const T0 = new Date('2026-10-24T12:00:00Z');

/** A DoH server: `answer(name, type)` gives [ip, ttl] pairs, or a status to fail with. */
function doh(answer: (name: string, type: string) => [string, number][] | number = () => [['192.0.2.1', 300]]) {
  const asked: string[] = [];
  globalThis.fetch = (async (url: string) => {
    const u = new URL(url);
    const name = u.searchParams.get('name')!, type = u.searchParams.get('type')!;
    asked.push(`${u.host} ${name} ${type}`);
    const a = answer(name, type);
    if (typeof a === 'number') return new Response('', { status: a });
    return Response.json({ Answer: a.map(([data, TTL]) => ({ type: type === 'A' ? 1 : 28, data, TTL })) });
  }) as unknown as typeof fetch;
  return asked;
}

beforeEach(() => { resetDnsCache(); setSystemTime(T0); });
afterEach(() => { globalThis.fetch = realFetch; setSystemTime(); });

const later = (s: number) => setSystemTime(new Date(T0.getTime() + s * 1000));

describe('the resolver cache', () => {
  test('a second lookup within the TTL asks nobody', async () => {
    const asked = doh();
    expect(await resolveIPv4('example.com')).toEqual(['192.0.2.1']);
    later(299);
    expect(await resolveIPv4('EXAMPLE.com.')).toEqual(['192.0.2.1']);
    expect(asked.length).toBe(1);
    later(301);
    await resolveIPv4('example.com');
    expect(asked.length).toBe(2);
  });

  test('a TTL under 30 s is kept for 30 s, and the shortest TTL in an answer counts', async () => {
    const asked = doh(() => [['192.0.2.1', 5], ['192.0.2.2', 600]]);
    await resolveIPv4('example.com');
    later(29);
    await resolveIPv4('example.com');
    expect(asked.length).toBe(1);
    later(31);
    await resolveIPv4('example.com');
    expect(asked.length).toBe(2);
  });

  test('a TTL over 30 minutes is kept for 30 minutes', async () => {
    const asked = doh(() => [['192.0.2.1', 86_400]]);
    await resolveIPv4('example.com');
    later(29 * 60);
    await resolveIPv4('example.com');
    expect(asked.length).toBe(1);
    later(30 * 60 + 1);
    await resolveIPv4('example.com');
    expect(asked.length).toBe(2);
  });

  test('an empty answer is kept for the floor; a failed lookup is not kept at all', async () => {
    const asked = doh((name) => (name === 'down.example.com' ? 503 : []));
    expect(await resolveIPv6('v4only.example.com')).toEqual([]);
    later(20);
    await resolveIPv6('v4only.example.com');
    expect(asked.length).toBe(1);

    expect(await resolveIPv4('down.example.com')).toEqual([]);
    expect(await resolveIPv4('down.example.com')).toEqual([]);
    expect(asked.length).toBe(3);
  });

  test('the upstream is part of the key', async () => {
    const asked = doh();
    await resolveIPv4('example.com', 'https://a.example/dns-query');
    await resolveIPv4('example.com', 'https://b.example/dns-query');
    await resolveIPv4('example.com', 'https://a.example/dns-query');
    expect(asked).toEqual(['a.example example.com A', 'b.example example.com A']);
  });

  test(`past ${CACHE_MAX} names the least recently used goes`, async () => {
    const asked = doh();
    await resolveIPv4('n0.example.com');
    await resolveIPv4('n1.example.com');
    for (let i = 2; i < CACHE_MAX; i++) await resolveIPv4(`n${i}.example.com`);
    await resolveIPv4('n0.example.com'); // touched: now the most recent
    await resolveIPv4(`n${CACHE_MAX}.example.com`); // one past the bound: n1 goes, n0 stays
    const before = asked.length;
    await resolveIPv4('n0.example.com');
    expect(asked.length).toBe(before);
    await resolveIPv4('n1.example.com');
    expect(asked.length).toBe(before + 1);
  });

  test('lookups of the same name at the same moment share one request', async () => {
    const asked = doh();
    const all = await Promise.all([resolveIPv4('example.com'), resolveIPv4('example.com'), resolveIPv4('example.com')]);
    expect(all).toEqual([['192.0.2.1'], ['192.0.2.1'], ['192.0.2.1']]);
    expect(asked.length).toBe(1);
  });

  test('resolveDNS asks for A and AAAA at the same time', async () => {
    let started = 0;
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    globalThis.fetch = (async (url: string) => {
      if (++started === 2) release();
      await gate; // asked one after the other, the second never starts and this hangs
      const type = new URL(url).searchParams.get('type');
      return Response.json({ Answer: [{ type: type === 'A' ? 1 : 28, data: type === 'A' ? '192.0.2.1' : '2001:db8::1', TTL: 60 }] });
    }) as unknown as typeof fetch;
    expect(await resolveDNS('example.com')).toEqual({ ipv4: ['192.0.2.1'], ipv6: ['2001:db8::1'] });
  });
});

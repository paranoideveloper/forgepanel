/**
 * The subscription endpoint: `/<securePath>/sub/<sub_token>[/<format>]`.
 *
 * One user, one URL. What comes back is the union of:
 *   - the user's VPS inbounds, from the canonical feed the ForgePanel Go side
 *     pushed or the edge pulled,
 *   - the shared nodes in that feed (ForgeDNS tunnels usually live here),
 *   - the edge's own VLESS/Trojan-over-WebSocket entries, minted per user,
 *   - the chain proxy, when configured, as an explicit entry,
 *   - WARP, when accounts have been registered.
 *
 * Format is chosen by an explicit suffix, else `?app=`/`?format=`, else the
 * User-Agent — the same precedence `internal/api/sub.go` uses.
 */

import type { Env } from './env';
import type { EdgeConfig, EdgeSecrets } from './config/schema';
import { KV_KEYS } from './config/schema';
import { HttpStatus, subscriptionHeaders } from './common/http';
import { getJSON } from './config/store';
import { b64EncodeUtf8 } from './common/encoding';
import {
  type CanonicalFeed, emptyFeed, findUser, userinfoHeader, type FeedUser,
} from './edge/feed';
import { buildEdgeNodes } from './edge/nodes';
import { parseChainProxy } from './edge/chain';
import { warpNodes } from './warp/config';
import type { WarpAccount } from './warp/account';
import { loadCleanIPs } from './cleanip/list';
import { storeEntriesFor } from './cleanip/sample';
import { resolveDNS } from './dns/resolve';
import {
  canonicalSubFormat, detectFormat, renderSubscription, classify,
  type OriginTaggedNode, type SubFormat,
} from './export/subscription';
import { buildServerlessXray, serverlessVariant } from './export/serverless';
import { buildSmartFragmentXray } from './export/smartfrag';
import { loadExternalNodes } from './edge/external';
import type { Node } from './model/node';
import type { PatternMode } from './export/uri';

export interface SubContext {
  env: Env;
  cfg: EdgeConfig;
  secrets: EdgeSecrets;
  host: string;
}

/**
 * Everything the edge can advertise, in the order clients should see it.
 *
 * The independent reads — clean IPs, the Worker's own DNS, the feed, external
 * subscriptions, WARP — run concurrently: they used to run one after another, a
 * DoH round-trip plus four KV reads end to end on every subscription fetch. The
 * caller may pass the feed it already read.
 */
export async function assembleNodes(
  ctx: SubContext, user: FeedUser | null, feedIn?: CanonicalFeed,
): Promise<OriginTaggedNode[]> {
  const { cfg, env } = ctx;

  const [clean, resolved, feed, external, accounts] = await Promise.all([
    loadCleanIPs(env),
    // A DoH failure just means fewer addresses, not a broken subscription.
    resolveDNS(ctx.host, !cfg.enableIPv6, cfg.dohUpstream).catch(() => ({ ipv4: [] as string[], ipv6: [] as string[] })),
    feedIn ? Promise.resolve(feedIn) : getJSON<CanonicalFeed>(env, KV_KEYS.feed).then((f) => f ?? emptyFeed()),
    loadExternalNodes(env),
    getJSON<WarpAccount[]>(env, KV_KEYS.warp).then((a) => a ?? []),
  ]);

  // Addresses to front the edge with: the Worker host itself, its resolved IPs,
  // the manual clean IPs, the refreshed store (all of it, or this fetch's share
  // when cleanIPPerSub is set — cleanip/sample.ts), and any operator CDN fronts.
  const addresses: string[] = [
    ...resolved.ipv4, ...resolved.ipv6.map((ip) => `[${ip}]`),
    ...cfg.cleanIPs, ...storeEntriesFor(cfg, clean.entries, user?.sub_token ?? ''), ...cfg.customCdnAddrs,
  ];

  const edge = buildEdgeNodes({
    cfg,
    identity: {
      vlessUUID: user?.vless_uuid || cfg.vlessUUID,
      trojanPassword: user?.trojan_password || cfg.trojanPassword,
      subjectKey: user?.id ?? 'shared',
    },
    workerHost: ctx.host,
    addresses,
  });

  const out: OriginTaggedNode[] = [...classify(edge, 'edge')];

  if (user) out.push(...classify(user.nodes, 'vps'));

  if (feed.shared_nodes?.length) out.push(...classify(feed.shared_nodes, 'vps'));

  // Configs aggregated from other subscription URLs, cached by the cron.
  if (external.length) out.push(...classify(external, 'external'));

  if (cfg.chainProxy) {
    try {
      const chain = parseChainProxy(cfg.chainProxy);
      chain.remark = chain.remark || 'Chain proxy';
      chain.tag = chain.remark;
      out.push({ node: chain, origin: 'vps' });
    } catch {
      // A malformed chain proxy is caught at save time; skip it here rather
      // than failing every subscription if one slipped through an old config.
    }
  }

  if (accounts.length > 0) {
    const plain: Node[] = warpNodes(accounts, cfg.warp, false);
    const pro: Node[] = warpNodes(accounts, cfg.warp, true);
    out.push(...classify([...plain, ...pro], 'vps'));
  }

  return out;
}

/** Reads ?patt=, falling back to the configured default when absent or unknown. */
export function parsePattern(q: string | null, dflt: PatternMode): PatternMode {
  const v = (q ?? '').trim().toLowerCase();
  if (v === 'both' || v === '2') return 'both';
  if (['1', 'on', 'true', 'yes', 'only', 'patt'].includes(v)) return 'only';
  if (['0', 'off', 'false', 'no', 'plain'].includes(v)) return 'off';
  return dflt;
}

function resolveFormat(url: URL, explicit: string | undefined, ua: string): SubFormat | null {
  const requested = explicit || url.searchParams.get('format') || url.searchParams.get('app') || '';
  if (requested) return canonicalSubFormat(requested);
  return detectFormat(ua);
}

export async function handleSubscription(
  request: Request, segments: string[], ctx: SubContext,
): Promise<Response> {
  const url = new URL(request.url);
  const token = segments[0] ?? '';
  const explicit = segments[1];

  const format = resolveFormat(url, explicit, request.headers.get('User-Agent') ?? '');
  if (!format) {
    return new Response(
      `unsupported subscription format "${explicit ?? ''}"; supported: v2ray, clash, sing-box, xray, links, json`,
      { status: HttpStatus.NOT_FOUND, headers: { 'Vary': 'User-Agent' } },
    );
  }

  const feed = (await getJSON<CanonicalFeed>(ctx.env, KV_KEYS.feed)) ?? emptyFeed();
  const user = token ? findUser(feed, token) : null;

  // ?serverless=cf|google → a proxy-LESS Xray config that fragments the TLS
  // ClientHello on a DIRECT connection (edgetunnel "workerless"): the last-ditch
  // fallback for when every proxy IP is blocked but the destination is only
  // SNI-filtered, not null-routed. Xray-only; needs no node or token.
  if (url.searchParams.has('serverless')) {
    const v = serverlessVariant(url.searchParams.get('serverless') ?? undefined);
    return new Response(buildServerlessXray(ctx.cfg, v), {
      status: HttpStatus.OK,
      headers: subscriptionHeaders(
        `forgeedge-serverless-${v.id}.json`,
        'application/json; charset=utf-8',
        b64EncodeUtf8(ctx.cfg.subTitle),
        userinfoHeader(user),
      ),
    });
  }

  // ?smartfrag=1 → a self-contained Xray config that fans the worker's own VLESS
  // proxy across every TLS-fragment length in one leastPing group, so the client
  // pins whichever length beats the local DPI box. Xray-only.
  if (url.searchParams.has('smartfrag')) {
    const edge = buildEdgeNodes({
      cfg: ctx.cfg,
      identity: {
        vlessUUID: user?.vless_uuid || ctx.cfg.vlessUUID,
        trojanPassword: user?.trojan_password || ctx.cfg.trojanPassword,
        subjectKey: user?.id ?? 'shared',
      },
      workerHost: ctx.host,
      addresses: [ctx.host],
    }).filter((n) => n.protocol === 'vless' && n.port === 443);
    if (edge.length === 0) {
      return new Response('smart fragment needs a VLESS edge node on 443', { status: HttpStatus.NOT_FOUND });
    }
    return new Response(buildSmartFragmentXray(ctx.cfg, edge[0], ctx.cfg.subTitle), {
      status: HttpStatus.OK,
      headers: subscriptionHeaders(
        'forgeedge-smartfrag.json',
        'application/json; charset=utf-8',
        b64EncodeUtf8(ctx.cfg.subTitle),
        userinfoHeader(user),
      ),
    });
  }

  // An unknown token yields a VALID but empty subscription rather than a 404,
  // so an attacker cannot enumerate which tokens exist by status code. This
  // mirrors `internal/api/sub.go`.
  const nodes = user || feed.users.length === 0 ? await assembleNodes(ctx, user, feed) : [];

  // ?patt=1/only → pattern links; ?patt=both → normal + patterned copies;
  // ?patt=0/off → plain. Without the parameter, the Worker's own default.
  const pattern = parsePattern(url.searchParams.get('patt'), ctx.cfg.subPattern ?? 'off');

  const rendered = renderSubscription(format, {
    cfg: ctx.cfg,
    nodes,
    title: ctx.cfg.subTitle,
    pattern,
  });

  return new Response(rendered.body, {
    status: HttpStatus.OK,
    headers: subscriptionHeaders(
      rendered.filename,
      rendered.contentType,
      b64EncodeUtf8(ctx.cfg.subTitle),
      userinfoHeader(user),
    ),
  });
}

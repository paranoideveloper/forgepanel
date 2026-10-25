/**
 * Panel API, all under `/<securePath>/api/…`.
 *
 * Authorisation model: every route except `/login` and `/logout` requires a
 * valid session or the machine token. The secure path gets you to the door; the
 * password opens it.
 */

import type { Env } from '../env';
import type { EdgeConfig, EdgeSecrets } from '../config/schema';
import { KV_KEYS } from '../config/schema';
import { HttpStatus, respond, safeError } from '../common/http';
import { clearSessionCookie } from '../auth';
import {
  loadConfig, saveConfig, rotateSecurePath, migrateConfig, getJSON, getJSONStrict, putJSON,
} from '../config/store';
import { handleLogin, handleLogout, handlePasswordSet, identifyCaller } from './authapi';
import { panelStats } from './stats';
import { handleBackupExport, handleBackupRestore } from './backupapi';
import { handleUsersAPI } from './users_api';
import { directoryFor, updateFeedIndex } from '../accounts/directory';
import { loadUsageBase } from '../accounts/fold';
import { loadCleanIPs, refreshCleanIPs, isValidCleanEntry } from '../cleanip/list';
import { refreshExternalSubs, loadExternalNodes } from '../edge/external';
import { probeCleanIP } from '../cleanip/probe';
import { validateConfig } from '../config/validate';
import { scanWarpEndpoints } from '../warp/scanner';
import type { WarpAccount } from '../warp/account';
import { wireguardConf } from '../warp/config';
import {
  checkForUpdate, cachedUpdateView, status as deployStatus, type CfCredentials, type UpdateInfo,
} from '../deploy/cloudflare';
import { sanitizeFeed, type CanonicalFeed, emptyFeed } from '../edge/feed';
import { maskProxyLink } from '../edge/chain';
import { healthSummary, outboundCandidates, probeOutbounds, saveHealth } from '../protocols/probe_outbound';
import type { OutboundHealth } from '../protocols/retry';
import { VERSION } from '../version';

export interface PanelContext {
  env: Env;
  cfg: EdgeConfig;
  secrets: EdgeSecrets;
  origin: string;
  host: string;
}

/** Proxy links whose credentials are hidden whenever the config is read back. */
const MASKED_LINKS = ['chainProxy', 'exit'] as const;

/** The config as it may be shown: the same, with proxy-link credentials masked. */
export function redactConfig(cfg: EdgeConfig): EdgeConfig {
  const out = { ...cfg };
  for (const k of MASKED_LINKS) out[k] = maskProxyLink(cfg[k] ?? '');
  return out;
}

/**
 * Undo redactConfig for a link that comes back exactly as it was shown: it is
 * the stored one, untouched. Every editor reads the whole config, changes one
 * field and writes it all back (this panel, the bot, ForgePanel), so without
 * this any save would replace a working credential with the mask. An edited
 * link that still carries the mask is left for validation to refuse.
 */
export function restoreMasked(incoming: Record<string, unknown>, stored: EdgeConfig): void {
  for (const k of MASKED_LINKS) {
    const shown = maskProxyLink(stored[k] ?? '');
    if (typeof incoming[k] === 'string' && incoming[k] !== '' && incoming[k] === shown) incoming[k] = stored[k];
  }
}

function credentials(env: Env): CfCredentials | null {
  if (!env.CF_API_TOKEN || !env.CF_ACCOUNT_ID) return null;
  return { accountID: env.CF_ACCOUNT_ID, apiToken: env.CF_API_TOKEN };
}

export async function handlePanelAPI(
  request: Request, segments: string[], ctx: PanelContext,
): Promise<Response> {
  const { env, secrets } = ctx;
  const route = segments.join('/');

  // A browser authenticates with the session cookie the password issued; the
  // bot and the ForgePanel VPS have no browser and present the machine
  // credential (the deploy/feed push token) as a bearer instead. Credential
  // guesses on either are throttled per IP (authapi.ts, throttle.ts).
  const caller = await identifyCaller(request, secrets);
  if (caller instanceof Response) return caller;

  // --- login and logout are the only unauthenticated routes ---------------
  if (route === 'login') return handleLogin(request, ctx, caller);
  if (route === 'logout') return handleLogout(request, ctx, caller);

  // --- everything below requires a session OR the machine push token ------
  // The ForgePanel VPS has no admin password, so the push token it already
  // holds is enough to drive machine-safe actions (register WARP, read config,
  // download a WARP .conf) without it ever seeing the password.
  if (!caller.machine && !caller.session) {
    return respond(false, HttpStatus.UNAUTHORIZED, 'Unauthorized.');
  }

  if (route === 'users' || route.startsWith('users/') || route === 'usage') {
    return handleUsersAPI(request, segments, ctx);
  }

  switch (route) {
    case 'password':
      return handlePasswordSet(request, ctx, caller);

    case 'status': {
      const clean = await loadCleanIPs(env);
      const feed = (await getJSON<CanonicalFeed>(env, KV_KEYS.feed)) ?? emptyFeed();
      const external = await loadExternalNodes(env);
      const update = await getJSON<UpdateInfo>(env, KV_KEYS.updateCheck);
      const creds = credentials(env);
      const base = `${ctx.origin}/${secrets.securePath}`;
      const stats = await panelStats(ctx, feed, creds);
      // Without users ever, both resolve with no KV operation.
      const [dir, usage] = await Promise.all([directoryFor(env, ctx.cfg), loadUsageBase(env, ctx.cfg)]);
      return respond(true, HttpStatus.OK, undefined, {
        version: VERSION,
        // The last update check (cron or the Tools button), judged against the
        // version running NOW — the stored result predates any later upload.
        update: cachedUpdateView(update, VERSION),
        host: ctx.host,
        panel: `${base}/panel`,
        dohEndpoint: `${base}/dns-query`,
        subscriptionTemplate: `${base}/sub/<sub_token>`,
        // The share-page and its tokenless (shared) form, plus the DPI-fallback
        // configs — the links an operator actually hands out.
        landingShared: `${base}/import/`,
        landingTemplate: `${base}/import/<sub_token>`,
        subShared: `${base}/sub/`,
        serverless: `${base}/sub/?serverless=cf`,
        smartFragment: `${base}/sub/?smartfrag=1`,
        feedPushEndpoint: `${base}/api/feed`,
        feedPushToken: secrets.feedPushToken,
        securePathRotatedAt: secrets.rotatedAt,
        backendMode: ctx.cfg.backend.enabled ? ctx.cfg.backend.url : 'off',
        outboundHealth: healthSummary(await getJSON<OutboundHealth>(env, KV_KEYS.health)),
        users: feed.users.length || dir.count,
        accounts: {
          source: dir.source, users: dir.count, dormant: dir.dormant,
          sharedAccess: ctx.cfg.accounts.sharedAccess, sharedOn: dir.sharedOn,
          foldAt: usage?.at ?? null, flushMs: usage?.flushMs ?? null,
        },
        feedGeneratedAt: feed.generated_at,
        cleanIPs: { count: clean.entries.length, updatedAt: clean.updatedAt },
        externalSubs: { count: external.length, sources: ctx.cfg.externalSubs.length },
        // Cloudflare usage (only with a bound token), sockets in this isolate,
        // feed traffic, and the subscription's entry count — see stats.ts.
        ...stats,
        deployment: creds
          ? await deployStatus(creds, env.CF_PAGES === '1' ? 'pages' : 'workers', ctx.host.split('.')[0])
          : null,
      });
    }

    case 'config': {
      if (request.method === 'GET') {
        return respond(true, HttpStatus.OK, undefined, redactConfig(ctx.cfg));
      }
      if (request.method === 'PUT') {
        const raw = await request.json().catch(() => null);
        if (!raw || typeof raw !== 'object') return respond(false, HttpStatus.BAD_REQUEST, 'Body must be a config object.');
        restoreMasked(raw as Record<string, unknown>, ctx.cfg);
        const merged = migrateConfig(raw as Partial<EdgeConfig>);
        // usersRev is server-managed: a stale draft or the bot's
        // read-modify-write must never move it back.
        const stored = await getJSONStrict<Partial<EdgeConfig>>(env, KV_KEYS.config).catch(() => null);
        merged.usersRev = typeof stored?.usersRev === 'string' ? stored.usersRev : ctx.cfg.usersRev;
        const errors = validateConfig(merged);
        if (errors.length) return respond(false, HttpStatus.BAD_REQUEST, errors.join('; '), { errors });
        await saveConfig(env, merged, 'panel');
        return respond(true, HttpStatus.OK, 'Saved.', redactConfig(merged));
      }
      return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'GET or PUT');
    }

    case 'backup':
      return handleBackupExport(request, ctx);

    case 'backup/restore':
      return handleBackupRestore(request, ctx, caller);

    case 'outbound/probe': {
      // Behind the same session-or-token gate as every route here: it opens
      // sockets from this Worker, which is not something to hand to anyone.
      if (request.method !== 'GET' && request.method !== 'POST') {
        return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'GET or POST');
      }
      const candidates = await outboundCandidates(ctx.cfg);
      if (!candidates.length) {
        return respond(true, HttpStatus.OK, 'No relays, NAT64 prefixes or exit are configured.', { results: [] });
      }
      const results = await probeOutbounds(candidates);
      const health = await saveHealth(env, results);
      return respond(true, HttpStatus.OK, undefined, { updatedAt: health.updatedAt, results });
    }

    case 'rotate-path': {
      if (request.method !== 'POST') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'POST only');
      const fresh = await rotateSecurePath(env, true);
      return respond(true, HttpStatus.OK, 'Rotated. Every previous URL is dead.', {
        securePath: fresh.securePath,
        panel: `${ctx.origin}/${fresh.securePath}/panel`,
      }, { 'Set-Cookie': clearSessionCookie() });
    }

    case 'clean-ip/probe': {
      const target = new URL(request.url).searchParams.get('target') ?? '';
      if (!isValidCleanEntry(target)) return respond(false, HttpStatus.BAD_REQUEST, 'target must be a host or IP');
      // Several attempts: a single probe from one colo says very little.
      const attempts = await Promise.all([0, 1, 2].map(() => probeCleanIP(target)));
      const ok = attempts.filter((a) => a.ok);
      return respond(true, HttpStatus.OK, undefined, {
        target,
        successRate: `${ok.length}/${attempts.length}`,
        avgLatencyMs: ok.length ? Math.round(ok.reduce((s, a) => s + a.elapsedMs, 0) / ok.length) : null,
        attempts,
      });
    }

    case 'clean-ip/refresh': {
      if (request.method !== 'POST') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'POST only');
      const store = await refreshCleanIPs(env, ctx.cfg.cleanIPSources, ctx.cfg.cleanIPRandomCount);
      return respond(true, HttpStatus.OK, undefined, store);
    }

    case 'external/refresh': {
      if (request.method !== 'POST') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'POST only');
      const store = await refreshExternalSubs(env, ctx.cfg.externalSubs);
      return respond(true, HttpStatus.OK, undefined, { updatedAt: store.updatedAt, count: store.nodes.length, sources: store.sources });
    }

    case 'warp/scan': {
      if (request.method !== 'POST') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'POST only');
      const result = await scanWarpEndpoints(ctx.cfg.backend, 24, secrets.securePath);
      return respond(true, HttpStatus.OK,
        result.measuredBy === 'none'
          ? 'Candidates only: no Backend Mode VPS is configured, and a Worker cannot send UDP. No latencies were measured.'
          : 'Measured by the ForgePanel backend.',
        result);
    }

    case 'warp/accounts': {
      if (request.method !== 'POST') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'POST only');

      // Import-only: the panel registers WARP from the VPS (which CAN reach
      // Cloudflare's WARP API) and POSTs the accounts here to store. A Worker
      // cannot register them itself — a fetch() to api.cloudflareclient.com is a
      // Cloudflare-owned host and the edge refuses that subrequest (error 1104),
      // the same CF→CF block that stops a Worker connecting to a Cloudflare IP.
      // So there is no self-registration path here; the accounts must be pushed.
      const raw = await request.text().catch(() => '');
      let imported: { accounts?: WarpAccount[] } | null = null;
      try { imported = raw ? JSON.parse(raw) : null; } catch { imported = null; }
      const accounts = (imported?.accounts ?? []).filter(
        (a) => a && a.privateKey && a.publicKey && a.warpIPv6 && a.reserved,
      );
      if (accounts.length === 0) {
        return respond(false, HttpStatus.BAD_REQUEST,
          'POST {"accounts":[…]} of WARP accounts registered by the ForgePanel. ' +
          'A Worker cannot register WARP itself (Cloudflare blocks the edge→WARP-API request), ' +
          'so registration runs on the panel host and the accounts are pushed here.');
      }
      await putJSON(env, KV_KEYS.warp, accounts);
      return respond(true, HttpStatus.OK, `Stored ${accounts.length} WARP account(s).`,
        accounts.map((a: WarpAccount) => ({ publicKey: a.publicKey, warpIPv6: a.warpIPv6 })));
    }

    case 'warp/conf': {
      // The raw wg-quick .conf for the Amnezia app / any WireGuard client:
      // `plain` is a standard WireGuard tunnel, `pro` adds AmneziaWG's
      // junk-packet obfuscation. Built from the registered account, so WARP
      // must have been registered first.
      const accounts = (await getJSON<WarpAccount[]>(env, KV_KEYS.warp)) ?? [];
      if (accounts.length === 0) {
        return respond(false, HttpStatus.NOT_FOUND,
          'No WARP accounts are registered yet — register WARP first, then download the .conf.');
      }
      const ep = ctx.cfg.warp.endpoints[0] || 'engage.cloudflareclient.com:2408';
      return respond(true, HttpStatus.OK, undefined, {
        plain: wireguardConf(accounts[0], ep, ctx.cfg.warp, false),
        pro: wireguardConf(accounts[0], ep, ctx.cfg.warp, true),
      });
    }

    case 'update-check': {
      const info = await checkForUpdate(ctx.cfg.updateRepo, VERSION);
      await putJSON(env, KV_KEYS.updateCheck, info);
      return respond(true, HttpStatus.OK, undefined, info);
    }

    case 'feed': {
      // Also reachable with the push token (see router.ts) so the Go panel can
      // POST without a browser session.
      if (request.method === 'GET') {
        const feed = (await getJSON<CanonicalFeed>(env, KV_KEYS.feed)) ?? emptyFeed();
        return respond(true, HttpStatus.OK, undefined, feed);
      }
      return handleFeedPush(request, env);
    }

    default:
      return respond(false, HttpStatus.NOT_FOUND, `unknown panel route "${route}"`);
  }
}

/** The feed is stored either way; an index that fails to update catches up on the next push. */
async function indexFeed(env: Env, feed: CanonicalFeed): Promise<void> {
  try {
    await updateFeedIndex(env, feed);
  } catch (e) {
    console.log('[forgeedge] feed index not updated:', safeError(e));
  }
}

/** Accept a canonical feed push from the ForgePanel VPS. */
export async function handleFeedPush(request: Request, env: Env): Promise<Response> {
  if (request.method !== 'POST' && request.method !== 'PUT') {
    return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'POST or PUT');
  }
  const raw = await request.json().catch(() => null);
  const { feed, warnings } = sanitizeFeed(raw);
  if (feed.users.length === 0 && warnings.length) {
    return respond(false, HttpStatus.BAD_REQUEST, warnings.join('; '), { warnings });
  }
  await putJSON(env, KV_KEYS.feed, feed);
  await indexFeed(env, feed);
  return respond(true, HttpStatus.OK, 'Feed accepted.', {
    users: feed.users.length,
    sharedNodes: feed.shared_nodes?.length ?? 0,
    warnings,
  });
}

/** Pull the canonical feed from the panel — the alternative to a push. */
export async function pullFeed(env: Env, cfg: EdgeConfig): Promise<{ ok: boolean; detail: string }> {
  if (!cfg.feedPullURL) return { ok: false, detail: 'no feedPullURL configured' };
  try {
    const res = await fetch(cfg.feedPullURL, {
      headers: cfg.feedPullToken ? { Authorization: `Bearer ${cfg.feedPullToken}` } : {},
    });
    if (!res.ok) return { ok: false, detail: `pull returned ${res.status}` };
    const { feed, warnings } = sanitizeFeed(await res.json());
    if (feed.users.length === 0 && warnings.length) {
      return { ok: false, detail: warnings.join('; ') };
    }
    await putJSON(env, KV_KEYS.feed, feed);
    await indexFeed(env, feed);
    return { ok: true, detail: `pulled ${feed.users.length} user(s)` };
  } catch (e) {
    return { ok: false, detail: safeError(e) };
  }
}

export { loadConfig };

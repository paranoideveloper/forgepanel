/**
 * ForgeEdge — the Cloudflare Worker deployment target for ForgePanel.
 *
 * WHAT IT IS. A Worker that terminates VLESS and Trojan over WebSocket at
 * Cloudflare's edge, serves DoH, and serves the SAME canonical subscription the
 * ForgePanel VPS serves — so a subscriber has one URL that carries their VPS
 * inbounds, the edge entries, and their ForgeDNS tunnels together, with url-test
 * failover between them.
 *
 * WHAT IT IS NOT, and cannot be. A Worker has outbound TCP via
 * `cloudflare:sockets` and nothing else — no UDP socket, no raw IP, no QUIC, no
 * inbound listener on an arbitrary port. So the edge can carry VLESS/Trojan over
 * WS and DNS-over-UDP-as-DoH, and NOTHING ELSE. Hysteria2, TUIC, WireGuard,
 * voice/video calls and games all need real UDP, which means they need a real
 * server. That is what Backend Mode is for: the Worker becomes a WebSocket relay
 * in front of the operator's own ForgePanel node, contributing the Cloudflare
 * anycast entry IP and TLS while the VPS does the proxying.
 */

import type { Env } from './env';
import { route } from './router';
import { loadConfig, KVReadError } from './config/store';
import { refreshCleanIPs } from './cleanip/list';
import { refreshExternalSubs } from './edge/external';
import { checkForUpdate } from './deploy/cloudflare';
import { pullFeed } from './panel/handler';
import { runHealthCron } from './protocols/probe_outbound';
import { putJSON } from './config/store';
import { KV_KEYS } from './config/schema';
import { VERSION } from './version';
import { runFold } from './accounts/fold';

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    try {
      return await route(request, env, ctx);
    } catch (e) {
      // KV briefly unreadable with no cached copy: say "try again", which clients
      // do, rather than a 400 that looks like a permanent refusal.
      if (e instanceof KVReadError) {
        console.error('[forgeedge] kv unavailable', e.message);
        return new Response('Service Unavailable', { status: 503, headers: { 'Retry-After': '5' } });
      }
      // Never leak a stack trace to an unauthenticated caller: on this product,
      // an error page that names the software is a fingerprint.
      console.error('[forgeedge] unhandled', e);
      return new Response('Bad Request', { status: 400 });
    }
  },

  /**
   * Cron work, all of it optional and all of it failure-tolerant: a Worker whose
   * scheduled handler throws still serves traffic, and none of these tasks are
   * on the data path.
   *
   * The trigger is hourly for the usage fold. The other tasks run only on the
   * ticks at 00, 06, 12 and 18 UTC, so their KV writes stay what they were. A
   * Worker still on the old 6-hourly trigger passes the gate on every tick and
   * folds every 6 hours instead.
   */
  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    // Each task runs on its own: one failing (a source down, a GitHub rate limit)
    // used to abort every task after it in the same tick.
    const task = async (name: string, fn: () => Promise<void>): Promise<void> => {
      try {
        await fn();
      } catch (e) {
        console.error(`[forgeedge] cron ${name} failed:`, e instanceof Error ? e.message : e);
      }
    };
    ctx.waitUntil((async () => {
      let cfg;
      try {
        cfg = await loadConfig(env);
      } catch (e) {
        console.error('[forgeedge] cron: config unreadable, skipping tick:', e instanceof Error ? e.message : e);
        return;
      }

      // No KV operation at all on a Worker that never had users.
      await task('fold', async () => {
        const r = await runFold(env, cfg);
        if (r.ran) console.log(`[forgeedge] usage folded${r.changed ? '' : ' (unchanged)'}`);
      });

      if (new Date(controller.scheduledTime).getUTCHours() % 6 !== 0) return;

      await task('cleanips', async () => {
        if (!cfg.cleanIPRefresh) return;
        const store = await refreshCleanIPs(env, cfg.cleanIPSources, cfg.cleanIPRandomCount);
        console.log(`[forgeedge] clean IPs refreshed: ${store.entries.length} entries`);
      });

      await task('extsubs', async () => {
        if (!cfg.externalSubs.length) return;
        const store = await refreshExternalSubs(env, cfg.externalSubs);
        console.log(`[forgeedge] external subs merged: ${store.nodes.length} nodes from ${store.sources.length} sources`);
      });

      await task('feed', async () => {
        if (!cfg.feedPullURL) return;
        const result = await pullFeed(env, cfg);
        console.log(`[forgeedge] feed pull: ${result.detail}`);
      });

      await task('health', () => runHealthCron(env, cfg));

      await task('update', async () => {
        if (!cfg.autoUpdateCheck) return;
        const info = await checkForUpdate(cfg.updateRepo, VERSION);
        await putJSON(env, KV_KEYS.updateCheck, info);
        if (info.updateAvailable) {
          console.log(`[forgeedge] update available: ${info.current} → ${info.latest} (${info.releaseURL ?? ''})`);
        }
      });
    })());
  },
};

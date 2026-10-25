/**
 * Request routing.
 *
 * Two disjoint surfaces:
 *
 *  1. THE DATA PATH — `/vl/…` and `/tr/…` WebSocket upgrades. These are NOT
 *     under the secure path, on purpose: those URLs are handed to every
 *     subscriber inside their config, so putting the admin secret in them would
 *     leak it to every user and to anyone who sees a config file. The
 *     credential (UUID / Trojan password) is what authenticates here.
 *
 *  2. THE CONTROL PATH — panel, API, subscriptions, DoH. All under the
 *     compulsory secure path. Anything that does not match falls through to the
 *     decoy, so a scanner cannot tell a ForgeEdge Worker from an ordinary site.
 */

import type { Env } from './env';
import { HttpStatus, respond, timingSafeEqual } from './common/http';
import { loadConfig, loadSecrets, rotateSecurePath } from './config/store';
import { setRuntime, setRuntimeConfig } from './config/runtime';
import { matchSecurePath } from './auth';
import { vlessOverWS, vlessOverSocket } from './protocols/vless';
import { trojanOverWS, trojanOverSocket } from './protocols/trojan';
import { xhttpSession, xhttpToBackend } from './protocols/xhttp';
import { forwardToBackend } from './protocols/backend';
import { admitIP, releaseConnection, ingressCap } from './protocols/limits';
import type { OutboundOptions } from './protocols/outbound';
import { handleDoH } from './dns/doh';
import { handleSubscription } from './sub';
import { handlePanelAPI, handleFeedPush } from './panel/handler';
import { panelHTML } from './panel/ui';
import { appAsset } from './panel/manifest';
import { attemptAllowed, attemptFailed, attemptSucceeded } from './panel/throttle';
import { tooManyAttempts } from './panel/authapi';
import { landingHTML } from './panel/landing';
import { handleTelegram } from './telegram/bot';
import { getJSON } from './config/store';
import { KV_KEYS } from './config/schema';
import { type CanonicalFeed, emptyFeed } from './edge/feed';
import { directoryFor } from './accounts/directory';
import { accountsFor, backendGate } from './accounts/session';
import { statusForToken } from './accounts/status';
import { exitLink } from './edge/chain';
import { loadHealth } from './protocols/probe_outbound';

/**
 * The decoy for unmatched paths.
 *
 * When `fallbackHost` is set the request is reverse-proxied there, so the Worker
 * presents a real, complete website. Otherwise it is a plain 404 — quiet, and
 * indistinguishable from an empty Worker.
 */
async function decoy(request: Request, fallbackHost: string): Promise<Response> {
  if (!fallbackHost) return new Response('Not Found', { status: HttpStatus.NOT_FOUND });
  const url = new URL(request.url);
  url.hostname = fallbackHost;
  url.protocol = 'https:';
  url.port = '';
  // The panel's session cookie and the machine bearer belong to this Worker;
  // forwarding them would hand them to the third-party site behind the decoy.
  const headers = new Headers(request.headers);
  for (const h of ['Cookie', 'Authorization', 'CF-Connecting-IP', 'X-Real-IP', 'X-Forwarded-For']) headers.delete(h);
  try {
    return await fetch(new Request(url.toString(), {
      method: request.method,
      headers,
      body: request.body,
      redirect: 'manual',
    }));
  } catch {
    return new Response('Not Found', { status: HttpStatus.NOT_FOUND });
  }
}

/**
 * `ctx` is optional so a bare `route(request, env)` (the tests, the dev tools)
 * keeps working; with it the data path writes usage after the response.
 */
export async function route(request: Request, env: Env, ctx?: ExecutionContext): Promise<Response> {
  const url = new URL(request.url);
  const cfg = await loadConfig(env);
  // Secrets are a control-path concern only. Every proxied connection is a
  // WebSocket upgrade, so not loading them here keeps the data path to the one
  // (cached) config read.
  const isUpgrade = request.headers.get('Upgrade')?.toLowerCase() === 'websocket';
  if (isUpgrade) setRuntimeConfig(cfg);

  const outbound: OutboundOptions = {
    proxyIPMode: cfg.proxyIPMode,
    proxyIPs: cfg.proxyIPs,
    nat64Prefixes: cfg.nat64Prefixes,
    dohUpstream: cfg.dohUpstream,
    // The names this Worker answers on: a client asking for one is asking the
    // Worker to dial itself, which only a relay can do.
    workerHosts: cfg.customDomain ? [url.hostname, cfg.customDomain] : [url.hostname],
    blockMailSubmission: cfg.blockMailSubmission,
    exit: exitLink(cfg.exitMode, cfg.exit),
    exitStrict: cfg.exitStrict === true,
    // Read only when a retry or an exit dial needs it, and cached per isolate (probe_outbound.ts).
    health: () => loadHealth(env),
  };
  if (cfg.exitMode !== 'off' && !outbound.exit) {
    // Validation keeps this out of a saved config; one written straight to KV can still carry it.
    console.error('[forgeedge] exitMode is on but exit is not a usable proxy link; dialling direct');
  }
  const ingress = ingressCap(cfg.limits);

  // --- 1. data path -------------------------------------------------------
  if (isUpgrade) {
    // Who may connect: every user's credentials, or only the shared one on a
    // Worker that never had users (no KV operation then).
    const accounts = await accountsFor(env, cfg, request, url, ctx);
    // Backend Mode short-circuits everything: the Worker relays the upgrade to
    // the operator's VPS, which has real UDP and the full protocol matrix.
    if (cfg.backend.enabled && (cfg.backend.url || (cfg.backend.urls ?? []).length)) {
      // A local user is admitted by their path token; a refusal is the decoy.
      const gate = backendGate(accounts, cfg);
      if (gate.refuse) return decoy(request, cfg.fallbackHost);
      if (gate.viaBackend) {
        const result = await forwardToBackend(request, cfg.backend, gate.meter);
        if (!result.ok) gate.meter?.done();
        // Strict (fallbackToEdge off): the answer is the backend's or nothing —
        // traffic never exits from a Cloudflare IP.
        if (result.ok || !cfg.backend.fallbackToEdge) return result.response;
        console.log('[forgeedge] every backend refused the upgrade; terminating at the edge');
      }
    }

    const kind = url.pathname.split('/').filter(Boolean)[0];
    if (kind !== 'vl' && kind !== 'tr') return decoy(request, cfg.fallbackHost);

    // Admitted HERE, not at the top of the branch. The two paths above take no
    // slot on purpose: Backend Mode returns a relayed fetch() Response whose
    // socket lifetime the Worker never sees, and the decoy never reaches a
    // handler — the release hooks live inside vless.ts/trojan.ts, so admitting
    // on either would take a slot nothing can ever give back and would lock out
    // every user behind that IP for the life of the isolate.
    const admit = admitIP(request.headers.get('CF-Connecting-IP') ?? '', cfg.limits);
    // Refused with the SAME decoy an unmatched path gets, never a 429: a
    // distinctive status on /vl/… tells a scanner exactly what this Worker is,
    // which is what the decoy design above exists to prevent.
    if (!admit.ok) return decoy(request, cfg.fallbackHost);

    try {
      if (kind === 'vl') {
        return vlessOverWS(request, {
          uuid: cfg.vlessUUID, outbound, dohUpstream: cfg.dohUpstream, handle: admit.handle, ingress, accounts,
        });
      }
      return trojanOverWS(request, {
        password: cfg.trojanPassword, outbound, handle: admit.handle, ingress, dohUpstream: cfg.dohUpstream, accounts,
      });
    } catch (e) {
      // worker.ts turns any throw out of here into a bare 400, so without this
      // the slot leaks silently and the limiter becomes the outage.
      releaseConnection(admit.handle);
      throw e;
    }
  }

  // --- 1b. XHTTP stream-one data path --------------------------------------
  // A POST to /xv/… (VLESS) or /xt/… (Trojan). Same exit rules as WebSocket:
  // Backend Mode first, strict means the backend's answer or nothing.
  if (!isUpgrade && request.method === 'POST' && cfg.xhttp !== false) {
    const kind = url.pathname.split('/').filter(Boolean)[0];
    if (kind === 'xv' || kind === 'xt') {
      setRuntimeConfig(cfg);
      const accounts = await accountsFor(env, cfg, request, url, ctx);
      if (cfg.backend.enabled && (cfg.backend.url || (cfg.backend.urls ?? []).length)) {
        const gate = backendGate(accounts, cfg);
        if (gate.refuse) return decoy(request, cfg.fallbackHost);
        if (gate.viaBackend) {
          const result = await xhttpToBackend(request, cfg.backend, gate.meter);
          if (!result.ok) gate.meter?.done();
          if (result.ok || !cfg.backend.fallbackToEdge) return result.response;
        }
      }
      const admit = admitIP(request.headers.get('CF-Connecting-IP') ?? '', cfg.limits);
      if (!admit.ok) return decoy(request, cfg.fallbackHost);
      try {
        return xhttpSession(request, (sock) => {
          if (kind === 'xv') {
            vlessOverSocket(sock, '', {
              uuid: cfg.vlessUUID, outbound, dohUpstream: cfg.dohUpstream, handle: admit.handle,
              byteStream: true, ingress, accounts,
            });
          } else {
            trojanOverSocket(sock, '', {
              password: cfg.trojanPassword, outbound, handle: admit.handle, byteStream: true, ingress,
              dohUpstream: cfg.dohUpstream, accounts,
            });
          }
        });
      } catch (e) {
        releaseConnection(admit.handle);
        throw e;
      }
    }
  }

  // --- 2. control path ----------------------------------------------------
  const secrets = await loadSecrets(env);
  setRuntime(cfg, secrets);
  const segments = matchSecurePath(url.pathname, secrets.securePath);
  if (!segments) return decoy(request, cfg.fallbackHost);

  const head = segments[0] ?? '';
  const rest = segments.slice(1);
  const origin = url.origin;

  switch (head) {
    case 'panel':
      return new Response(panelHTML(secrets.securePath, !secrets.adminHash), {
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'Referrer-Policy': 'no-referrer',
          'X-Content-Type-Options': 'nosniff',
        },
      });

    // The panel's install manifest and icon. Here and nowhere else: at the root
    // they would fingerprint the Worker (see panel/manifest.ts). Like the panel
    // page they need no session — browsers fetch manifests without cookies.
    case 'manifest.webmanifest':
    case 'icon.svg':
    case 'icon.png':
      return appAsset(head, secrets.securePath);

    case 'api':
      return handlePanelAPI(request, rest, { env, cfg, secrets, origin, host: url.hostname });

    case 'sub':
      return handleSubscription(request, rest, { env, cfg, secrets, host: url.hostname });

    case 'import': {
      // End-user onboarding page: /<securePath>/import/<sub_token>. Built from the
      // subscriber's own token — one-tap import + a QR, no admin secret exposed.
      const subToken = rest[0] ?? '';
      // A user's token adds their account card; any other token gets the
      // generic page unchanged, so it cannot tell which tokens exist.
      const status = await statusForToken(env, cfg, subToken).catch(() => null);
      return new Response(landingHTML(url.hostname, secrets.securePath, subToken, cfg.subTitle, status ?? undefined), {
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'Referrer-Policy': 'no-referrer',
          'X-Content-Type-Options': 'nosniff',
        },
      });
    }

    case 'dns-query':
      return handleDoH(request, cfg.dohUpstream);

    case 'feed': {
      // Machine-to-machine push from the ForgePanel VPS. Authorised by the push
      // token, NOT by a browser session — there is no browser on that side.
      // Guesses are throttled like the panel's (panel/throttle.ts): the token is
      // random unless an operator chose FEED_PUSH_TOKEN themselves.
      const ip = request.headers.get('CF-Connecting-IP') ?? '';
      const gate = attemptAllowed('feed', ip);
      if (!gate.ok) return tooManyAttempts(gate.retryAfter);
      const bearer = (request.headers.get('Authorization') ?? '').replace(/^Bearer\s+/i, '');
      if (!timingSafeEqual(bearer, secrets.feedPushToken)) {
        attemptFailed('feed', ip);
        return respond(false, HttpStatus.UNAUTHORIZED, 'Invalid feed push token.');
      }
      attemptSucceeded('feed', ip);
      return handleFeedPush(request, env);
    }

    case 'telegram': {
      const feed = (await getJSON<CanonicalFeed>(env, KV_KEYS.feed)) ?? emptyFeed();
      // The feed's users, or else the panel's own (no KV without users ever).
      const dir = feed.users.length ? null : await directoryFor(env, cfg);
      return handleTelegram(request, {
        cfg, secrets, origin,
        subTokens: dir?.source === 'local' ? [...dir.byToken.keys()] : feed.users.map((u) => u.sub_token),
        rotateSecurePath: async () => (await rotateSecurePath(env, true)).securePath,
      });
    }

    default:
      return decoy(request, cfg.fallbackHost);
  }
}

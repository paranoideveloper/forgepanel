/**
 * One data-path connection's accounting: whose credential it carries, whether
 * it may proceed, and the hooks the protocol handlers call as bytes move.
 *
 * The router builds the context for every edge-terminated session. On a Worker
 * that never had users the directory is the shared-only memo: the credential
 * check accepts exactly what it accepted before (the shared UUID or Trojan
 * password, compared in constant time), nothing is metered and nothing is
 * written. With users, a refusal of any kind (unknown, disabled, expired, over
 * a cap, too many sessions or devices) throws the same error a wrong
 * credential always has, so a scanner cannot tell them apart.
 */

import type { Env } from '../env';
import type { EdgeConfig, LimitsConfig } from '../config/schema';
import { loadConfig } from '../config/store';
import type { CredentialCheck } from '../protocols/framing';
import type { RelayMeter } from '../protocols/backend';
import { directoryFor, resolve, type Directory } from './directory';
import { loadUsageBase } from './fold';
import { admits, remaining, userState } from './policy';
import { maybeFlush, registry, type AcctHandle, type DownSocket } from './usage';
import type { Principal } from './types';

export interface AccountsContext {
  env: Env;
  /** The request's execution context: usage parts are written after the response. */
  ctx?: { waitUntil(p: Promise<unknown>): void };
  dir: Directory;
  /** The second path segment: a local user's path token, or the shared link's digest. */
  pathTok: string;
  /** CF-Connecting-IP; kept in memory only, never written. */
  ip: string;
  limits: LimitsConfig;
}

/**
 * The accounts context of one data-path request. A Worker that never had users
 * gets the shared-only directory with no KV operation; one with users reads
 * its cached directory and usage base.
 */
export async function accountsFor(
  env: Env, cfg: EdgeConfig, request: Request, url: URL, ctx?: AccountsContext['ctx'],
): Promise<AccountsContext> {
  const dir = await directoryFor(env, cfg);
  if (dir.hasUsers) await loadUsageBase(env, cfg);
  return {
    env, ctx, dir,
    pathTok: url.pathname.split('/').filter(Boolean)[1] ?? '',
    ip: request.headers.get('CF-Connecting-IP') ?? '',
    limits: cfg.limits,
  };
}

/**
 * How often a metered session looks for a kill issued from another request.
 * It may have no byte left to notice it with: a slow client can still be
 * draining what the Worker already sent.
 */
export const KILL_POLL_MS = 5_000;
let killPollMs = KILL_POLL_MS;

/** Test seam: a shorter poll, so the test need not wait five seconds. */
export function setKillPollMs(ms: number): void {
  killPollMs = ms;
}

export class AcctSession {
  principal: Principal | null = null;
  handle: AcctHandle | null = null;
  private poll: ReturnType<typeof setInterval> | null = null;

  constructor(private readonly a: AccountsContext) {}

  /** The VLESS credential check: resolves the UUID and remembers whose it is. */
  vless(): CredentialCheck {
    return (uuid) => (this.principal = resolve(this.a.dir, { uuid }, this.a.pathTok)) !== null;
  }

  /** The Trojan check, on the digest the client sent: no hashing per connection. */
  trojan(): CredentialCheck {
    return (digest) => (this.principal = resolve(this.a.dir, { th: digest }, this.a.pathTok)) !== null;
  }

  /**
   * Admit the session once its header has parsed. `headerBytes` is the chunk
   * that carried the header, which is counted as upload like every other byte.
   * Returns the socket to send down on: the client's own, metered when the
   * Worker has users. `close` ends the session if its user is cut off.
   */
  admit<T extends DownSocket>(socket: T, headerBytes: number, close: () => void): T {
    if (!this.a.dir.hasUsers || !this.principal) return socket;
    const reg = registry();
    const r = reg.admit(this.principal, this.a.ip, Date.now(), this.a.limits);
    if (!r.ok) throw new Error('invalid user');
    const h = r.handle;
    this.handle = h;
    reg.onKill(h, close);
    reg.onActivity(h, () => { void this.recheck(); });
    reg.meterUp(h, headerBytes);
    // Created here, in the session's own request, so its closers may run.
    this.poll = setInterval(() => {
      if (!reg.isKilled(h)) return;
      this.stopPoll();
      reg.closeKilled(h);
    }, killPollMs);
    this.flush();
    return reg.wrapDown(h, socket);
  }

  /**
   * Client-to-destination bytes after the header. A session cut off from
   * another request is closed here, from its own, and the chunk refused.
   */
  up(n: number): void {
    if (!this.handle) return;
    registry().meterUp(this.handle, n);
    if (registry().isKilled(this.handle)) throw new Error('invalid user');
  }

  /** Hooked to close, error and the ingress overflow; idempotent. */
  release(): void {
    this.stopPoll();
    if (!this.handle || this.handle.released) return;
    registry().release(this.handle);
    this.flush();
  }

  private stopPoll(): void {
    if (this.poll !== null) clearInterval(this.poll);
    this.poll = null;
  }

  private flush(): void {
    void maybeFlush(this.a.env, this.a.ctx);
  }

  /** Re-resolve the user in the directory as it is now and run the policy again. */
  private async recheck(): Promise<void> {
    const h = this.handle;
    if (!h || h.released) return;
    // A long session's bytes reach KV on the same paced bucket as any other.
    this.flush();
    try {
      const cfg = await loadConfig(this.a.env);
      const dir = await directoryFor(this.a.env, cfg);
      if (dir.hasUsers) await loadUsageBase(this.a.env, cfg);
      const p = h.uid === '_shared' ? (dir.sharedOn ? dir.shared : null) : (dir.byUid.get(h.uid) ?? null);
      registry().recheck(h, p);
    } catch {
      // A failed read keeps the session; the next burst of activity tries again.
    }
  }
}

/** What a Backend Mode request may do. The edge sees only its path, never its credential. */
export type BackendGate =
  | { refuse: true }
  | { refuse: false; viaBackend: boolean; meter?: RelayMeter };

/**
 * Admission for Backend Mode, by path token. A local user's token is checked
 * against the policy and counted as a session. Only a user with a cap the edge
 * enforces is relayed through JavaScript (`meter`), so their bytes can be
 * counted; everyone else keeps the native splice, whose end the Worker never
 * sees, so no live slot is taken for them. A user routed to the edge skips the
 * backend only when falling back to the edge is allowed at all.
 */
export function backendGate(a: AccountsContext, cfg: EdgeConfig, now = Date.now()): BackendGate {
  const { dir } = a;
  if (!dir.hasUsers) return { refuse: false, viaBackend: true };
  const p = a.pathTok ? dir.byPath.get(a.pathTok) : undefined;
  if (!p || p.kind !== 'local') {
    // A link that is no local user's needs shared access. Feed users' links
    // are their server's to check: the VPS knows their credentials.
    return dir.source === 'local' && !dir.sharedOn ? { refuse: true } : { refuse: false, viaBackend: true };
  }
  if (p.route === 'edge' && cfg.backend.fallbackToEdge) return { refuse: false, viaBackend: false };
  const reg = registry();
  const facts = reg.facts(p, now);
  if (!admits(userState(p, facts, now))) return { refuse: true };
  if (remaining(p, facts) === null) {
    reg.book(p, now);
    void maybeFlush(a.env, a.ctx);
    return { refuse: false, viaBackend: true };
  }
  const r = reg.admit(p, a.ip, now, a.limits);
  if (!r.ok) return { refuse: true };
  const h = r.handle;
  return {
    refuse: false,
    viaBackend: true,
    meter: {
      up: (n) => reg.meterUp(h, n),
      down: (n) => reg.meterDown(h, n),
      done: () => {
        reg.release(h);
        void maybeFlush(a.env, a.ctx);
      },
      onKill: (close) => reg.onKill(h, close),
    },
  };
}

/**
 * The panel's sign-in surface: who is calling, login, logout, and setting the
 * admin password.
 *
 * Kept apart from handler.ts because it is the part of the API an
 * unauthenticated caller can reach, and so the part that carries the attempt
 * throttle (throttle.ts).
 */

import type { EdgeSecrets } from '../config/schema';
import { HttpStatus, respond, safeError, timingSafeEqual } from '../common/http';
import { hashPassword } from '../common/password';
import {
  checkPassword, clearSessionCookie, isAuthenticated, issueSession, sessionCookieHeader,
} from '../auth';
import { randomToken, saveSecrets } from '../config/store';
import { attemptAllowed, attemptFailed, attemptSucceeded } from './throttle';
import type { PanelContext } from './handler';

const MIN_PASSWORD = 10;
const MAX_PASSWORD = 256;

export interface Caller {
  /** CF-Connecting-IP; empty when the request never crossed the edge. */
  ip: string;
  /** Presented the deploy token (the feed push token) as a bearer. */
  machine: boolean;
  /** Holds a valid session cookie. */
  session: boolean;
}

export function tooManyAttempts(retryAfter: number): Response {
  return respond(false, HttpStatus.TOO_MANY, `Too many attempts. Try again in ${retryAfter} s.`,
    { retryAfter }, { 'Retry-After': String(retryAfter) });
}

/**
 * Work out who is calling, once per request.
 *
 * A bearer from a caller with no session is a guess at the deploy token, so it
 * goes through the token throttle — that is what gates the forgot-password form.
 * A caller WITH a session is never throttled for its bearer: the ForgePanel
 * client sends both, and a stale token beside a good cookie is a
 * misconfiguration to report, not an attack to lock out.
 */
export async function identifyCaller(request: Request, secrets: EdgeSecrets): Promise<Caller | Response> {
  const ip = request.headers.get('CF-Connecting-IP') ?? '';
  const bearer = (request.headers.get('Authorization') ?? '').replace(/^Bearer\s+/i, '');
  const session = await isAuthenticated(request, secrets);
  if (bearer === '') return { ip, machine: false, session };
  if (session) return { ip, machine: timingSafeEqual(bearer, secrets.feedPushToken), session };

  const gate = attemptAllowed('token', ip);
  if (!gate.ok) return tooManyAttempts(gate.retryAfter);
  const machine = timingSafeEqual(bearer, secrets.feedPushToken);
  if (machine) attemptSucceeded('token', ip);
  else attemptFailed('token', ip);
  return { ip, machine, session };
}

async function readPassword(request: Request): Promise<string> {
  const body = (await request.json().catch(() => null)) as { password?: unknown } | null;
  return typeof body?.password === 'string' ? body.password : '';
}

function passwordProblem(password: string): string | null {
  if (password.length < MIN_PASSWORD) return `Choose a password of at least ${MIN_PASSWORD} characters.`;
  if (password.length > MAX_PASSWORD) return `Choose a password of at most ${MAX_PASSWORD} characters.`;
  return null;
}

async function storePassword(secrets: EdgeSecrets, password: string): Promise<void> {
  secrets.adminSalt = randomToken(12);
  secrets.adminHash = await hashPassword(secrets.adminSalt, password);
}

async function withSession(secrets: EdgeSecrets): Promise<Record<string, string>> {
  return { 'Set-Cookie': sessionCookieHeader(await issueSession(secrets)) };
}

export async function handleLogin(request: Request, ctx: PanelContext, caller: Caller): Promise<Response> {
  const { env, secrets } = ctx;
  if (request.method !== 'POST') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'POST only');
  const password = await readPassword(request);

  // First-run: no password has ever been set. This used to accept the FIRST
  // anonymous POST — and the secure path is inside every subscription URL, so
  // anyone holding a user's link could claim the panel. Only the holder of the
  // deploy token may set the first password now.
  if (!secrets.adminHash) {
    if (!caller.machine) {
      return respond(false, HttpStatus.UNAUTHORIZED,
        'No password is set yet. Set it from your bot (🔑), or enter the deploy token.');
    }
    const problem = passwordProblem(password);
    if (problem) return respond(false, HttpStatus.BAD_REQUEST, problem);
    await storePassword(secrets, password);
    await saveSecrets(env, secrets);
    return respond(true, HttpStatus.OK, 'Password set.', { firstRun: true }, await withSession(secrets));
  }

  // Refused before the password is even hashed: a lockout that still checked
  // would change only the error code, not the guessing rate.
  const gate = attemptAllowed('password', caller.ip);
  if (!gate.ok) return tooManyAttempts(gate.retryAfter);

  const check = await checkPassword(secrets, password);
  if (!check.ok) {
    attemptFailed('password', caller.ip);
    return respond(false, HttpStatus.UNAUTHORIZED, 'Wrong password.');
  }
  attemptSucceeded('password', caller.ip);

  // A hash from an older scheme is replaced now that the password is known. The
  // session key is left alone, so the upgrade signs nobody out. Best effort: a
  // spent KV write quota must not turn a correct password into a failed login;
  // the next sign-in simply tries again.
  if (check.rehash) {
    try {
      await storePassword(secrets, password);
      await saveSecrets(env, secrets);
    } catch (e) {
      console.log('[forgeedge] password hash upgrade skipped:', safeError(e));
    }
  }
  return respond(true, HttpStatus.OK, 'Signed in.', { firstRun: false }, await withSession(secrets));
}

export async function handleLogout(request: Request, ctx: PanelContext, caller: Caller): Promise<Response> {
  if (request.method !== 'POST') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'POST only');
  const cleared = { 'Set-Cookie': clearSessionCookie() };

  // Clearing the cookie alone leaves a copied token valid until it expires;
  // rotating the session key ends it, and every other session with it. Only a
  // caller holding a live session may rotate: the secure path is inside every
  // subscription URL, so an anonymous logout that wrote to KV would let anyone
  // with a user's link sign the admin out and spend the daily write quota.
  if (!caller.session) return respond(true, HttpStatus.OK, 'Signed out.', null, cleared);

  ctx.secrets.sessionKey = randomToken(32);
  try {
    await saveSecrets(ctx.env, ctx.secrets);
  } catch (e) {
    return respond(false, HttpStatus.INTERNAL,
      `Signed out of this browser only: the session key could not be rotated (${safeError(e)}).`, null, cleared);
  }
  return respond(true, HttpStatus.OK, 'Signed out. Every session was closed.', null, cleared);
}

/**
 * Set or change the admin password. Three callers: the bot's 🔑 button and the
 * panel's forgot-password form, both with the deploy token and no old password,
 * and the change-password form, with a session. No old password is asked of a
 * session either: a session can already read the deploy token from /status.
 *
 * Rotating the session key signs out every existing session. The caller gets a
 * fresh one under the new key, so the browser that made the change stays in.
 */
export async function handlePasswordSet(request: Request, ctx: PanelContext, caller: Caller): Promise<Response> {
  const { env, secrets } = ctx;
  if (request.method !== 'PUT') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'PUT only');
  const password = await readPassword(request);
  const problem = passwordProblem(password);
  if (problem) return respond(false, HttpStatus.BAD_REQUEST, problem);

  await storePassword(secrets, password);
  secrets.sessionKey = randomToken(32);
  await saveSecrets(env, secrets);
  // Whoever just set the password knows it; a lockout earned by mistyping the
  // old one must not block signing in with the new one.
  attemptSucceeded('password', caller.ip);
  return respond(true, HttpStatus.OK, 'Password set. Every other session was signed out.', null,
    await withSession(secrets));
}

/**
 * The backup routes: download a backup, and preview or apply a restore.
 *
 * Both need a session or the machine bearer, like /config (handler.ts checks
 * that before routing here). The file format, the redaction and the restore
 * plan live in backup.ts; this is the HTTP and KV edge around them.
 */

import { HttpStatus, respond, safeError } from '../common/http';
import { saveConfig, saveSecrets, putJSON } from '../config/store';
import { issueSession, sessionCookieHeader } from '../auth';
import { MAX_BACKUP_BYTES, buildBackup, planRestore, readSections } from './backup';
import type { Caller } from './authapi';
import type { PanelContext } from './handler';

function flag(url: URL, name: string): boolean {
  const v = url.searchParams.get(name);
  return v === '1' || v === 'true';
}

/** GET /api/backup[?includeSecrets=1] */
export async function handleBackupExport(request: Request, ctx: PanelContext): Promise<Response> {
  if (request.method !== 'GET') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'GET only');
  const withSecrets = flag(new URL(request.url), 'includeSecrets');
  try {
    const bundle = await buildBackup(ctx.env, ctx.cfg, ctx.secrets, withSecrets);
    return respond(true, HttpStatus.OK, undefined, bundle, { 'Cache-Control': 'no-store' });
  } catch (e) {
    return respond(false, HttpStatus.INTERNAL, `Backup failed: ${safeError(e)}`);
  }
}

/**
 * POST /api/backup/restore[?preview=1][&restoreSecrets=1], the file as the body.
 * A preview plans the restore and answers with its summary; without one the
 * plan is applied.
 */
export async function handleBackupRestore(request: Request, ctx: PanelContext, caller: Caller): Promise<Response> {
  if (request.method !== 'POST') return respond(false, HttpStatus.METHOD_NOT_ALLOWED, 'POST only');
  const url = new URL(request.url);
  const text = await readCapped(request, MAX_BACKUP_BYTES);
  if (text === null) {
    return respond(false, HttpStatus.PAYLOAD_TOO_LARGE, `A backup file is at most ${MAX_BACKUP_BYTES} bytes.`);
  }
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { return respond(false, HttpStatus.BAD_REQUEST, 'The file is not JSON.'); }

  let stored: Record<string, unknown>;
  try {
    stored = await readSections(ctx.env);
  } catch (e) {
    return respond(false, HttpStatus.INTERNAL, `Could not read the current data: ${safeError(e)}`);
  }
  const plan = planRestore(raw, { cfg: ctx.cfg, secrets: ctx.secrets, stored }, flag(url, 'restoreSecrets'));
  if (Array.isArray(plan)) return respond(false, HttpStatus.BAD_REQUEST, plan.join('; '), { errors: plan });
  if (flag(url, 'preview')) {
    return respond(true, HttpStatus.OK, 'Preview only: nothing was written.', { applied: false, summary: plan.summary });
  }

  // The secrets go last: a write that fails part-way (the daily quota) then
  // leaves the Worker at its old address with the old sign-in, where the same
  // restore can simply be run again.
  const written: string[] = [];
  try {
    for (const s of plan.sections) {
      await putJSON(ctx.env, s.key, s.value);
      written.push(s.name);
    }
    if (plan.config) {
      await saveConfig(ctx.env, plan.config, 'backup');
      written.push('config');
    }
    if (plan.secrets) {
      await saveSecrets(ctx.env, plan.secrets);
      written.push('secrets');
    }
  } catch (e) {
    return respond(false, HttpStatus.INTERNAL,
      `Restore stopped after writing ${written.join(', ') || 'nothing'}: ${safeError(e)}`, { written });
  }

  // New secrets come with a new session key, so a browser keeps its sign-in
  // only through a fresh cookie; a machine caller has none to keep.
  const headers = plan.secrets && caller.session
    ? { 'Set-Cookie': sessionCookieHeader(await issueSession(plan.secrets)) }
    : undefined;
  return respond(true, HttpStatus.OK, written.length ? 'Restored.' : 'Nothing to restore: everything already matches.', {
    applied: true,
    summary: plan.summary,
    written,
    panel: plan.secrets && plan.summary.securePathChanges ? `${ctx.origin}/${plan.secrets.securePath}/panel` : null,
  }, headers);
}

/** The body as text, or null past `max` bytes. A declared oversize body is not read at all. */
async function readCapped(request: Request, max: number): Promise<string | null> {
  if (Number(request.headers.get('Content-Length') ?? 0) > max) return null;
  if (!request.body) return '';
  const reader = request.body.getReader();
  const td = new TextDecoder();
  let text = '';
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel();
      return null;
    }
    text += td.decode(value, { stream: true });
  }
  return text + td.decode();
}

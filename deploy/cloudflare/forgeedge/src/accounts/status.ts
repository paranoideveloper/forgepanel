/**
 * What the public page at /import/<token> may say about a subscription.
 *
 * Keyed by the secret token only, never by a name. Built from the cached
 * directory and usage: no KV operation per view once they are cached, and none
 * at all on a Worker that never had users. Any token that is not a user's gets
 * null, and with it the generic page, byte for byte, so the page cannot be used
 * to find out which tokens exist.
 */

import type { Env } from '../env';
import type { EdgeConfig } from '../config/schema';
import { directoryFor } from './directory';
import { loadUsageBase } from './fold';
import { statusView } from './policy';
import { registry } from './usage';
import type { StatusView } from './types';

export async function statusForToken(env: Env, cfg: EdgeConfig, token: string, now = Date.now()): Promise<StatusView | null> {
  if (!token || !cfg.usersRev) return null;
  const p = (await directoryFor(env, cfg, now)).byToken.get(token);
  if (!p) return null;
  await loadUsageBase(env, cfg, now);
  return statusView(p, registry().facts(p, now), now);
}

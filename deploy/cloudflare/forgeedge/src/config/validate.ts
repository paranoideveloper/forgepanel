/**
 * Config validation.
 *
 * A whole PUT is rejected rather than partially applied: a config carrying a
 * broken chain proxy or a junk clean-IP entry would corrupt every subscription
 * rendered after it, and a half-saved config is harder to reason about than a
 * refused one. Every problem is reported at once so the operator fixes the form
 * in one pass instead of playing whack-a-mole.
 *
 * Pure by design — no bindings, no sockets — so it is unit-testable and can be
 * reused by `forgectl edge` on the Go side if the lead wants a pre-flight check.
 */

import { type EdgeConfig, defaultConfig, INGRESS_BOUNDS } from './schema';
import { isValidCleanEntry } from '../cleanip/list';
import { parseChainProxy } from '../edge/chain';
import { safeError } from '../common/http';

export function validateConfig(cfg: EdgeConfig): string[] {
  const errors: string[] = [];

  if (!Array.isArray(cfg.protocols) || cfg.protocols.length === 0) {
    errors.push('protocols must list at least one of "vless", "trojan"');
  } else if (cfg.protocols.some((p) => p !== 'vless' && p !== 'trojan')) {
    errors.push('protocols may only contain "vless" and "trojan" (the edge terminates nothing else)');
  }

  if (!Array.isArray(cfg.ports) || cfg.ports.length === 0) {
    errors.push('ports must not be empty');
  } else {
    const allowed = new Set([...(cfg.httpPorts ?? []), ...(cfg.httpsPorts ?? [])]);
    for (const p of cfg.ports) {
      if (!allowed.has(p)) errors.push(`port ${p} is not a Cloudflare-reachable port`);
    }
  }

  // Empty would be silently replaced with a fresh random UUID on the next load,
  // cutting off every client that has the current one.
  if (!cfg.vlessUUID) errors.push('vlessUUID is required');
  else if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(cfg.vlessUUID)) {
    errors.push('vlessUUID is not a valid UUID');
  }
  if (cfg.xhttp !== undefined && typeof cfg.xhttp !== 'boolean') errors.push('xhttp must be true or false');
  if (cfg.blockMailSubmission !== undefined && typeof cfg.blockMailSubmission !== 'boolean') {
    errors.push('blockMailSubmission must be true or false');
  }
  if (cfg.subPattern !== undefined && !['off', 'only', 'both'].includes(cfg.subPattern)) {
    errors.push('subPattern must be off, only or both');
  }
  if ((cfg.protocols ?? []).includes('trojan') && !cfg.trojanPassword) {
    errors.push('trojanPassword is required when trojan is advertised');
  }

  for (const entry of cfg.cleanIPs ?? []) {
    if (!isValidCleanEntry(entry)) errors.push(`cleanIPs entry "${entry}" is not a host or IP`);
  }
  for (const entry of cfg.customCdnAddrs ?? []) {
    if (!isValidCleanEntry(entry)) errors.push(`customCdnAddrs entry "${entry}" is not a host or IP`);
  }
  if (cfg.cleanIPPerSub !== undefined && (!Number.isInteger(cfg.cleanIPPerSub) || cfg.cleanIPPerSub < 0)) {
    errors.push('cleanIPPerSub must be a whole number, 0 for every address');
  }
  if (cfg.cleanIPRotate !== undefined && !['off', 'fetch', 'daily'].includes(cfg.cleanIPRotate)) {
    errors.push('cleanIPRotate must be off, fetch or daily');
  }
  for (const url of cfg.cleanIPSources ?? []) {
    try {
      const u = new URL(url);
      if (u.protocol !== 'https:') errors.push(`cleanIPSources entry "${url}" must be https`);
    } catch {
      errors.push(`cleanIPSources entry "${url}" is not a URL`);
    }
  }

  if (cfg.chainProxy) {
    try { parseChainProxy(cfg.chainProxy); } catch (e) { errors.push(`chainProxy: ${safeError(e)}`); }
  }

  if (cfg.backend?.enabled) {
    const pool = (cfg.backend.urls ?? []).length ? cfg.backend.urls : (cfg.backend.url ? [cfg.backend.url] : []);
    if (!pool.length) {
      errors.push('backend.enabled requires backend.url or backend.urls');
    }
    for (const raw of pool) {
      try {
        const u = new URL(raw);
        if (!['http:', 'https:', 'ws:', 'wss:'].includes(u.protocol)) {
          errors.push(`backend.url "${raw}" must be http(s):// or ws(s)://`);
        }
      } catch { errors.push(`backend.url "${raw}" is not a URL`); }
    }
    if (cfg.backend.strategy && !['sticky', 'ordered'].includes(cfg.backend.strategy)) {
      errors.push('backend.strategy must be "sticky" or "ordered"');
    }
    if (cfg.backend.timeoutMs !== undefined && (cfg.backend.timeoutMs < 500 || cfg.backend.timeoutMs > 15000)) {
      errors.push('backend.timeoutMs must be between 500 and 15000');
    }
  }

  if (cfg.proxyIPMode === 'nat64' && (cfg.nat64Prefixes ?? []).length === 0) {
    errors.push('proxyIPMode "nat64" needs at least one nat64Prefixes entry');
  }
  if (cfg.proxyIPMode === 'proxyip' && (cfg.proxyIPs ?? []).length === 0) {
    errors.push('proxyIPMode "proxyip" needs at least one proxyIPs entry');
  }
  for (const p of cfg.nat64Prefixes ?? []) {
    if (!/^\[[0-9A-Fa-f:]+\]$/.test(p)) errors.push(`nat64 prefix "${p}" must be a bracketed IPv6 prefix`);
  }

  if (cfg.fragment?.enabled) {
    if (cfg.fragment.lengthMin > cfg.fragment.lengthMax) errors.push('fragment.lengthMin must not exceed lengthMax');
    if (cfg.fragment.delayMin > cfg.fragment.delayMax) errors.push('fragment.delayMin must not exceed delayMax');
  }

  if (cfg.bestPingInterval !== undefined && cfg.bestPingInterval < 5) {
    errors.push('bestPingInterval below 5s will hammer the probe URL');
  }

  // The panel edits `limits` through a free-form JSON box, so this is the only
  // thing standing between a typo and a Worker that refuses every connection.
  const limits = cfg.limits;
  if (limits) {
    for (const key of ['perIPConcurrent', 'perIPNewPerMinute', 'perUUIDConcurrent'] as const) {
      const v = limits[key];
      if (!Number.isInteger(v) || v < 1) errors.push(`limits.${key} must be a positive integer`);
    }
    if (typeof limits.enabled !== 'boolean') errors.push('limits.enabled must be a boolean');
    for (const [key, [lo, hi]] of [
      ['ingressMaxBytes', INGRESS_BOUNDS.bytes], ['ingressMaxFrames', INGRESS_BOUNDS.frames],
    ] as const) {
      const v = limits[key];
      if (!Number.isInteger(v) || v < lo || v > hi) errors.push(`limits.${key} must be an integer from ${lo} to ${hi}`);
    }
  }

  const accounts = cfg.accounts;
  if (accounts) {
    if (typeof accounts.sharedAccess !== 'boolean') errors.push('accounts.sharedAccess must be a boolean');
    const b = accounts.usageWriteBudget;
    if (!Number.isInteger(b) || b < 50 || b > 800) errors.push('accounts.usageWriteBudget must be between 50 and 800');
  }
  if (cfg.usersRev !== undefined && typeof cfg.usersRev !== 'string') errors.push('usersRev must be a string');

  return errors;
}

/**
 * The type of every key the default config has, for a config read from a file
 * (a backup). validateConfig checks the values a renderer would trip on and
 * lets most type slips through — a port written as "443", a list turned into
 * one string — which a hand-edited file makes easy. Keys the defaults lack are
 * left alone, as migrateConfig leaves them. Run it after migrateConfig, which
 * fills every missing key.
 */
export function validateTypes(cfg: EdgeConfig): string[] {
  const errors: string[] = [];
  checkKind(defaultConfig(), cfg, '', errors);
  return errors;
}

function kindOf(v: unknown): string {
  if (Array.isArray(v)) return 'list';
  return v === null ? 'null' : typeof v;
}

const KIND_NAME: Record<string, string> = {
  string: 'a string', number: 'a number', boolean: 'a boolean', list: 'a list', object: 'an object',
};

function checkKind(want: unknown, got: unknown, path: string, errors: string[]): void {
  const kind = kindOf(want);
  // A Go nil slice marshals to null and the bot writes lists from Go, so a
  // running config can hold one; refusing it would make that Worker's own
  // backup impossible to restore.
  if (kind === 'list' && got === null) return;
  if (kindOf(got) !== kind) {
    errors.push(`${path} must be ${KIND_NAME[kind] ?? kind}`);
    return;
  }
  if (kind === 'list') {
    // Every list whose default is empty is a list of strings (hosts, URLs, rules).
    const sample = (want as unknown[])[0] ?? '';
    (got as unknown[]).forEach((item, i) => checkKind(sample, item, `${path}[${i}]`, errors));
    return;
  }
  if (kind === 'object') {
    for (const [key, w] of Object.entries(want as Record<string, unknown>)) {
      checkKind(w, (got as Record<string, unknown>)[key], path ? `${path}.${key}` : key, errors);
    }
  }
}

/**
 * Backup and restore: one versioned file with everything the Worker keeps in KV
 * apart from the feed, to undo a bad edit or to move a Worker to another
 * Cloudflare account.
 *
 * Without secrets (the default) the config's credentials are masked the way the
 * bot's /config dump masks them, and the sections that are mostly credentials
 * (WARP keys, the cached external configs) are left out, as are the panel's own
 * secrets. With secrets the file is a full copy: whoever holds it holds the
 * Worker.
 *
 * A restore is planned whole before anything is written. A file with any
 * problem writes nothing, and only the keys whose value actually changes are
 * written, each once — the free plan allows 1,000 KV writes a day and one a
 * second per key. The secure path, the client identity and the sign-in secrets
 * change only when the file carries them AND the caller asks for them, because
 * every link already handed out depends on them.
 *
 * The feed is not in the file: the ForgePanel VPS owns it and pushes it again.
 *
 * This file is the format, the redaction and the restore plan, and writes
 * nothing; the routes that read and write KV are in backupapi.ts.
 */

import type { Env } from '../env';
import { type EdgeConfig, type EdgeSecrets, KV_KEYS } from '../config/schema';
import { migrateConfig, getJSONStrict, randomToken, isValidSecurePath } from '../config/store';
import { validateConfig, validateTypes } from '../config/validate';
import { isValidCleanEntry } from '../cleanip/list';
import { MAX_TOTAL as MAX_EXTERNAL_NODES } from '../edge/external';
import { isNodeish } from '../edge/feed';
import { checkUsersDoc } from '../accounts/users';
import { VERSION } from '../version';

export const BACKUP_FORMAT = 'forgeedge-backup';
export const BACKUP_VERSION = 1;
/**
 * A restore body past this is refused unread. A full file with the most
 * external configs a refresh keeps is a few hundred KB; parsing much more would
 * not fit the free plan's ~10 ms of CPU.
 */
export const MAX_BACKUP_BYTES = 1024 * 1024;
/** What a masked credential reads as; the bot's /config dump uses the same. */
export const MASK = '••••';
/** A refused file reports at most this many problems; a broken list would otherwise list thousands. */
const MAX_ERRORS = 20;

/**
 * Config paths every link already handed out depends on: the client identity
 * store.ts mints once. A restore changes them only together with the secrets.
 */
const IDENTITY_PATHS = ['vlessUUID', 'trojanPassword', 'wsPathSalt'];

/**
 * Credentials and the operator's own servers. The bot's redactConfig masks
 * these and the identity above; a backup also masks the external subscription
 * URLs, which carry their own bearer token, and the feed pull URL, which names
 * the operator's VPS as backend.url does.
 */
const CREDENTIAL_PATHS = [
  'proxyIPs', 'chainProxy', 'telegramBotToken', 'feedPullToken', 'feedPullURL',
  'backend.url', 'backend.urls', 'backend.token', 'externalSubs',
];

/** The sign-in secrets a full backup carries. The session key stays: it belongs to one deployment. */
export interface BackupSecrets {
  securePath: string;
  feedPushToken: string;
  adminSalt: string;
  adminHash: string;
}

export interface BackupBundle {
  format: typeof BACKUP_FORMAT;
  version: number;
  createdAt: string;
  /** The ForgeEdge version that wrote the file. */
  appVersion: string;
  secretsIncluded: boolean;
  /** The running config; its credentials read MASK unless secretsIncluded. */
  config: Record<string, unknown>;
  secrets?: BackupSecrets;
  /** Plus one field per SECTIONS row whose KV key holds a value. */
  [section: string]: unknown;
}

interface Section {
  /** The field in the file. */
  name: string;
  key: string;
  /** Mostly credentials: only in a file exported with secrets. */
  secret: boolean;
  /** Problems with the section as read from a file; none means it is stored as is. */
  check(raw: unknown): string[];
  /** Entries, for the preview. */
  count(value: unknown): number;
}

/**
 * The KV-backed parts besides config and secrets. Anything that gains its own
 * KV key gets a row here and is then exported and restored with the rest. A
 * file holding a section this version has no row for is still accepted, and
 * that section is reported as skipped — never stored unchecked.
 */
const SECTIONS: Section[] = [
  {
    name: 'cleanIPs', key: KV_KEYS.cleanIPs, secret: false, check: checkCleanIPs,
    count: (v) => listLength(isRecord(v) ? v.entries : null),
  },
  { name: 'warp', key: KV_KEYS.warp, secret: true, check: checkWarp, count: listLength },
  {
    name: 'external', key: KV_KEYS.external, secret: true, check: checkExternal,
    count: (v) => listLength(isRecord(v) ? v.nodes : null),
  },
  {
    name: 'users', key: KV_KEYS.users, secret: true, check: checkUsersDoc,
    count: (v) => listLength(isRecord(v) ? v.users : null),
  },
];

/** Fields of the file that are not sections. */
const HEADER = new Set(['format', 'version', 'createdAt', 'appVersion', 'secretsIncluded', 'config', 'secrets']);

// --- export ---------------------------------------------------------------------

export async function buildBackup(
  env: Env, cfg: EdgeConfig, secrets: EdgeSecrets, withSecrets: boolean,
): Promise<BackupBundle> {
  const config = structuredClone(cfg) as unknown as Record<string, unknown>;
  if (!withSecrets) {
    // An empty value stays as it is: it tells the reader there is none.
    for (const path of [...IDENTITY_PATHS, ...CREDENTIAL_PATHS]) {
      if (!isEmpty(getPath(config, path))) setPath(config, path, MASK);
    }
  }
  const bundle: BackupBundle = {
    format: BACKUP_FORMAT, version: BACKUP_VERSION, createdAt: new Date().toISOString(),
    appVersion: VERSION, secretsIncluded: withSecrets, config,
  };
  if (withSecrets) {
    const { securePath, feedPushToken, adminSalt, adminHash } = secrets;
    bundle.secrets = { securePath, feedPushToken, adminSalt, adminHash };
  }
  const stored = await readSections(env, SECTIONS.filter((s) => withSecrets || !s.secret));
  for (const [name, value] of Object.entries(stored)) {
    if (value !== null) bundle[name] = value;
  }
  return bundle;
}

/** Strict reads: a failed one fails the export instead of quietly dropping the section. */
export async function readSections(env: Env, sections = SECTIONS): Promise<Record<string, unknown>> {
  const values = await Promise.all(sections.map((s) => getJSONStrict<unknown>(env, s.key)));
  return Object.fromEntries(sections.map((s, i) => [s.name, values[i]]));
}

// --- restore planning (pure) ------------------------------------------------------

export interface SectionChange {
  name: string;
  /**
   * replace: the file's value is written. same: it equals the stored one.
   * keep: the file has none, the stored one stays. skip: this version cannot
   * store it.
   */
  action: 'replace' | 'same' | 'keep' | 'skip';
  /** Entries in the file and in KV now, when known. */
  incoming: number | null;
  current: number | null;
}

export interface RestoreSummary {
  createdAt: string | null;
  appVersion: string | null;
  secretsIncluded: boolean;
  /** Dotted config paths whose value changes. Values are not echoed: some are credentials. */
  configChanges: string[];
  /** keep: this Worker's identity stays. same: the file's equals it. replace: the file's is written. */
  identity: 'keep' | 'same' | 'replace';
  securePathChanges: boolean;
  deployTokenChanges: boolean;
  passwordChanges: boolean;
  /** UUID, Trojan password or WS path salt: every client config handed out stops working. */
  clientIdentityChanges: boolean;
  sections: SectionChange[];
  /** KV writes an apply costs. */
  writes: number;
}

export interface RestorePlan {
  summary: RestoreSummary;
  /** null when the running config already equals the restored one. */
  config: EdgeConfig | null;
  secrets: EdgeSecrets | null;
  sections: { name: string; key: string; value: unknown }[];
}

export interface CurrentState {
  cfg: EdgeConfig;
  secrets: EdgeSecrets;
  /** The stored value of every SECTIONS key, by section name; null when absent. */
  stored: Record<string, unknown>;
}

/** Plan a restore, or return every problem with the file. Writes nothing. */
export function planRestore(raw: unknown, current: CurrentState, restoreSecrets: boolean): RestorePlan | string[] {
  const file = unwrap(raw);
  if (!isRecord(file) || file.format !== BACKUP_FORMAT) return ['not a ForgeEdge backup file'];
  const version = file.version;
  if (typeof version !== 'number' || !Number.isInteger(version) || version < 1) {
    return ['version must be a positive integer'];
  }
  if (version > BACKUP_VERSION) {
    return [`the file is backup format ${version}; this Worker reads up to ${BACKUP_VERSION}, so update it first`];
  }

  const errors: string[] = [];
  if (typeof file.secretsIncluded !== 'boolean') errors.push('secretsIncluded must be true or false');
  const withSecrets = file.secretsIncluded === true;
  if (restoreSecrets && !withSecrets) {
    errors.push('this file was exported without secrets, so there are none to restore');
  }
  const takeIdentity = restoreSecrets && withSecrets;

  // --- secrets
  let incomingSecrets: BackupSecrets | null = null;
  if (withSecrets) {
    const problems = checkSecrets(file.secrets);
    errors.push(...problems);
    if (!problems.length) incomingSecrets = file.secrets as BackupSecrets;
  }

  // --- config
  const own = current.cfg as unknown as Record<string, unknown>;
  let merged: EdgeConfig | null = null;
  if (!isRecord(file.config)) {
    errors.push('config must be an object');
  } else {
    merged = migrateConfig(structuredClone(file.config) as Partial<EdgeConfig>);
    const m = merged as unknown as Record<string, unknown>;
    // Taken from this Worker rather than the file: what a file without secrets
    // masked, and the identity unless it was asked for.
    const keep = new Set([...(takeIdentity ? [] : IDENTITY_PATHS), ...(withSecrets ? [] : CREDENTIAL_PATHS)]);
    for (const path of keep) setPath(m, path, structuredClone(getPath(own, path)));
    // usersRev names this Worker's own state, never a file's; a restored users
    // doc gets a fresh one below so every isolate reloads.
    m.usersRev = current.cfg.usersRev;
    for (const path of [...IDENTITY_PATHS, ...CREDENTIAL_PATHS]) {
      if (!keep.has(path) && getPath(m, path) === MASK) {
        errors.push(`config.${path} is masked, but the file says it carries secrets`);
      }
    }
    const problems = [...validateTypes(merged), ...validateConfig(merged)];
    // A setting can need a credential the file masked and this Worker lacks
    // (Backend Mode without a backend URL); say which, or the error makes no sense.
    if (problems.length && !withSecrets) {
      for (const path of CREDENTIAL_PATHS) {
        if (getPath(file.config, path) === MASK && isEmpty(getPath(own, path))) {
          problems.push(`${path} is masked in the file and this Worker has none: use a file with secrets, or set it here first`);
        }
      }
    }
    errors.push(...problems.map((e) => `config: ${e}`));
  }

  // --- sections
  const sectionChanges: SectionChange[] = [];
  const writes: RestorePlan['sections'] = [];
  for (const s of SECTIONS) {
    const stored = current.stored[s.name] ?? null;
    const currentCount = stored === null ? null : s.count(stored);
    if (!(s.name in file)) {
      sectionChanges.push({ name: s.name, action: 'keep', incoming: null, current: currentCount });
      continue;
    }
    const value = file[s.name];
    const problems = s.check(value);
    if (problems.length) {
      errors.push(...problems);
      continue;
    }
    const same = sameValue(value, stored);
    sectionChanges.push({ name: s.name, action: same ? 'same' : 'replace', incoming: s.count(value), current: currentCount });
    if (!same) writes.push({ name: s.name, key: s.key, value });
  }
  for (const name of Object.keys(file)) {
    if (HEADER.has(name) || SECTIONS.some((s) => s.name === name)) continue;
    const v = file[name];
    sectionChanges.push({ name, action: 'skip', incoming: Array.isArray(v) ? v.length : null, current: null });
  }

  const users = writes.find((w) => w.name === 'users');
  if (users && merged) {
    const rev = `l.${randomToken(6)}`;
    users.value = { ...(users.value as object), rev };
    merged.usersRev = rev;
  }

  if (errors.length || !merged) {
    return errors.length > MAX_ERRORS
      ? [...errors.slice(0, MAX_ERRORS), `…and ${errors.length - MAX_ERRORS} more`]
      : errors;
  }

  // --- what changes
  const configChanges = changedPaths(own, merged);
  const m = merged as unknown as Record<string, unknown>;
  const clientIdentityChanges = IDENTITY_PATHS.some((p) => !sameValue(getPath(m, p), getPath(own, p)));
  let secrets: EdgeSecrets | null = null;
  if (takeIdentity && incomingSecrets) {
    const s = incomingSecrets;
    const was = current.secrets;
    if (s.securePath !== was.securePath || s.feedPushToken !== was.feedPushToken
      || s.adminSalt !== was.adminSalt || s.adminHash !== was.adminHash) {
      secrets = {
        ...was,
        securePath: s.securePath, feedPushToken: s.feedPushToken, adminSalt: s.adminSalt, adminHash: s.adminHash,
        // As on a password change: every session signed in under the old
        // secrets ends, and the caller is handed a fresh one.
        sessionKey: randomToken(32),
        rotatedAt: s.securePath !== was.securePath ? new Date().toISOString() : was.rotatedAt,
      };
    }
  }

  const config = configChanges.length ? merged : null;
  return {
    config,
    secrets,
    sections: writes,
    summary: {
      createdAt: typeof file.createdAt === 'string' ? file.createdAt : null,
      appVersion: typeof file.appVersion === 'string' ? file.appVersion : null,
      secretsIncluded: withSecrets,
      configChanges,
      identity: !takeIdentity ? 'keep' : (secrets || clientIdentityChanges ? 'replace' : 'same'),
      securePathChanges: !!secrets && secrets.securePath !== current.secrets.securePath,
      deployTokenChanges: !!secrets && secrets.feedPushToken !== current.secrets.feedPushToken,
      passwordChanges: !!secrets && (secrets.adminHash !== current.secrets.adminHash
        || secrets.adminSalt !== current.secrets.adminSalt),
      clientIdentityChanges,
      sections: sectionChanges,
      writes: writes.length + (config ? 1 : 0) + (secrets ? 1 : 0),
    },
  };
}

// `curl …/api/backup > file` saves the API envelope around the file; take either.
function unwrap(raw: unknown): unknown {
  if (isRecord(raw) && raw.format === undefined && isRecord(raw.body)) return raw.body;
  return raw;
}

function checkSecrets(raw: unknown): string[] {
  if (!isRecord(raw)) return ['secrets must be an object when secretsIncluded is true'];
  const errors: string[] = [];
  if (Object.values(raw).includes(MASK)) errors.push('secrets are masked, but the file says it carries them');
  if (typeof raw.securePath !== 'string' || !isValidSecurePath(raw.securePath)) {
    errors.push('secrets.securePath must be 8-64 lowercase letters, digits or dashes');
  }
  // It is compared with a bearer header, so it must survive as one; shorter
  // than 16 characters it could be guessed.
  if (typeof raw.feedPushToken !== 'string' || !/^[\x21-\x7e]{16,512}$/.test(raw.feedPushToken)) {
    errors.push('secrets.feedPushToken must be 16-512 printable characters');
  }
  if (typeof raw.adminSalt !== 'string' || !raw.adminSalt) errors.push('secrets.adminSalt must be a non-empty string');
  if (typeof raw.adminHash !== 'string') errors.push('secrets.adminHash must be a string');
  return errors;
}

function checkCleanIPs(raw: unknown): string[] {
  if (!isRecord(raw) || !Array.isArray(raw.entries)) return ['cleanIPs must be an object with an entries list'];
  const errors: string[] = [];
  raw.entries.forEach((e, i) => {
    if (typeof e !== 'string' || !isValidCleanEntry(e)) errors.push(`cleanIPs.entries[${i}] is not a host or IP`);
  });
  if (!isStringList(raw.sources)) errors.push('cleanIPs.sources must be a list of strings');
  if (typeof raw.updatedAt !== 'string') errors.push('cleanIPs.updatedAt must be a string');
  return errors;
}

function checkWarp(raw: unknown): string[] {
  if (!Array.isArray(raw)) return ['warp must be a list of accounts'];
  const fields = ['privateKey', 'publicKey', 'warpIPv6', 'reserved'];
  return raw.flatMap((a, i) =>
    isRecord(a) && fields.every((f) => typeof a[f] === 'string' && a[f] !== '' && a[f] !== MASK)
      ? []
      : [`warp[${i}] is not a WARP account (privateKey, publicKey, warpIPv6, reserved)`]);
}

function checkExternal(raw: unknown): string[] {
  if (!isRecord(raw) || !Array.isArray(raw.nodes)) return ['external must be an object with a nodes list'];
  const errors: string[] = [];
  // More than a refresh ever keeps would make every subscription render slower.
  if (raw.nodes.length > MAX_EXTERNAL_NODES) {
    errors.push(`external holds ${raw.nodes.length} nodes; a refresh keeps at most ${MAX_EXTERNAL_NODES}`);
  }
  raw.nodes.forEach((n, i) => { if (!isNodeish(n)) errors.push(`external.nodes[${i}] is not a node`); });
  if (!isStringList(raw.sources)) errors.push('external.sources must be a list of strings');
  if (typeof raw.updatedAt !== 'string') errors.push('external.updatedAt must be a string');
  return errors;
}

// --- helpers --------------------------------------------------------------------------

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function isStringList(v: unknown): boolean {
  return Array.isArray(v) && v.every((s) => typeof s === 'string');
}

function listLength(v: unknown): number {
  return Array.isArray(v) ? v.length : 0;
}

function isEmpty(v: unknown): boolean {
  return v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0);
}

function getPath(obj: Record<string, unknown>, path: string): unknown {
  return path.split('.').reduce<unknown>((o, k) => (isRecord(o) ? o[k] : undefined), obj);
}

function setPath(obj: Record<string, unknown>, path: string, value: unknown): void {
  const parts = path.split('.');
  const last = parts.pop() as string;
  let cur = obj;
  for (const p of parts) {
    if (!isRecord(cur[p])) cur[p] = {};
    cur = cur[p] as Record<string, unknown>;
  }
  cur[last] = value;
}

/** Deep equality of JSON values; key order does not matter. */
function sameValue(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => sameValue(v, b[i]));
  }
  if (isRecord(a) && isRecord(b)) {
    const keys = Object.keys(a);
    return keys.length === Object.keys(b).length && keys.every((k) => k in b && sameValue(a[k], b[k]));
  }
  return false;
}

/** Dotted paths of the leaves that differ; a list counts as one leaf. */
function changedPaths(a: unknown, b: unknown, path = ''): string[] {
  if (isRecord(a) && isRecord(b)) {
    const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])].sort();
    return keys.flatMap((k) => changedPaths(a[k], b[k], path ? `${path}.${k}` : k));
  }
  return sameValue(a, b) ? [] : [path];
}

/**
 * The shapes of per-user accounts: what is stored in KV and what the rest of
 * the Worker sees.
 *
 * Three kinds of principal can hold a connection:
 *   - a local user, defined in the panel and stored in `forgeedge:users`;
 *   - a feed user, pushed by the ForgePanel VPS and indexed in
 *     `forgeedge:feedidx`, which takes precedence over local users;
 *   - `_shared`: the Worker's own UUID and Trojan password, which every
 *     bot-made link carries.
 * Usage is keyed by `uid`: the local user's id, `f:<id>` for a feed user, and
 * `_shared`. Raw client IPs are never part of any stored shape.
 */

export type Route = 'auto' | 'edge' | 'backend';

/** A manual reset: the period view at the moment of the reset, subtracted until the period ends. */
export interface ResetSnap {
  p: number;
  up: number;
  down: number;
  conns: number;
}

export interface LocalUser {
  /** 10 chars, immutable: the usage key. */
  id: string;
  name: string;
  /** Admin-only. */
  note: string;
  /** The subscription token. */
  token: string;
  uuid: string;
  /** Trojan password. */
  tpw: string;
  /** sha224(tpw), computed once at write time: hashing costs ~24 µs per user. */
  th: string;
  /** 24 hex chars: this user's WS/XHTTP path segment. */
  pt: string;
  on: boolean;
  route: Route;
  /** Bytes per period, 0 = unlimited. */
  limit: number;
  /** Epoch ms, 0 = never. */
  exp: number;
  /** Days of validity from the first connect; used only when exp is 0. */
  hold: number;
  /** Reset period in days, 0 = never. */
  rd: number;
  /** Sessions per period, 0 = unlimited. */
  rq: number;
  /** Distinct live client IPs, 0 = unlimited. */
  dev: number;
  /** Live sessions, 0 = the Worker's perUUIDConcurrent. */
  conc: number;
  rz?: ResetSnap;
  created: number;
  updated: number;
}

export interface LocalUsersDoc {
  v: 1;
  /** Equal to the config's usersRev written with it; '' before the first write. */
  rev: string;
  users: LocalUser[];
}

export interface FeedIndexEntry {
  id: string;
  token: string;
  on: boolean;
  exp: number;
  limit: number;
  /** used_traffic as the VPS last reported it. */
  used: number;
  uuid?: string;
  /** The Trojan password, kept so an unchanged one is not hashed again. */
  tp?: string;
  th?: string;
  /** Edge bytes the VPS has already merged into used, and the usage epoch it read them under. */
  acked?: number;
  ackedEpoch?: string;
  dev?: number;
  rq?: number;
}

export interface FeedIndexDoc {
  v: 1;
  digest: string;
  users: FeedIndexEntry[];
}

export type PrincipalKind = 'local' | 'feed' | 'shared';

/** One identity the edge can authenticate, with the policy that applies to it. */
export interface Principal {
  uid: string;
  kind: PrincipalKind;
  /** Local users only; '' otherwise. */
  name: string;
  token: string;
  on: boolean;
  exp: number;
  hold: number;
  rd: number;
  created: number;
  limit: number;
  rq: number;
  dev: number;
  conc: number;
  route: Route;
  /** '' when the principal has none of its own. */
  uuid: string;
  /** A local user's Trojan password, to mint their links; never shown anywhere. */
  tpw?: string;
  th: string;
  pt: string;
  rz?: ResetSnap;
  /** Feed users: used_traffic and edge_acked as the VPS reported them. */
  used?: number;
  acked?: number;
  ackedEpoch?: string;
}

export type UserState = 'disabled' | 'expired' | 'limited' | 'requests' | 'not_started' | 'active';

/** [up, down, conns] */
export type Triple = [number, number, number];

/**
 * `forgeedge:usage`, written only by the fold. Feed users are keyed `f:<id>`,
 * the shared credential `_shared`.
 */
export interface UsageDoc {
  v: 1;
  /** Minted once; a new epoch tells the VPS the counters started over. */
  epoch: string;
  at: number;
  flushMs: number;
  /** Isolates that wrote a part in the last 24 h. */
  active: number;
  /** The last UTC day (YYYYMMDD) folded into life and period, each exactly once. */
  archivedThrough: string;
  life: Record<string, Triple>;
  /** [periodIndex, rd, up, down, conns] */
  period: Record<string, [number, number, number, number, number]>;
  /** Days not archived yet. */
  open: Record<string, Record<string, Triple>>;
  first: Record<string, number>;
  last: Record<string, number>;
  /** Most distinct live IPs one isolate saw in the last 2 h. */
  dev: Record<string, number>;
}

/** [up, down, conns, first, last, peakIPs] */
export type PartRow = [number, number, number, number, number, number];

/** `forgeedge:acct:<YYYYMMDD>:<isolate>`: one isolate's cumulative counters for one UTC day. */
export interface PartDoc {
  v: 1;
  day: string;
  at: number;
  u: Record<string, PartRow>;
}

/** What the policy needs to know about one principal's usage. */
export interface UsageFacts {
  /** The usage doc's epoch, '' before the first fold. */
  epoch: string;
  /** First connect anywhere, 0 = never. */
  first: number;
  /** This period's traffic and sessions, after any manual reset. */
  periodUp: number;
  periodDown: number;
  periodConns: number;
  /** Lifetime edge bytes (feed users' caps count these). */
  lifeBytes: number;
  last: number;
}

/** What the public status page may show: nothing secret, nothing about anyone else. */
export interface StatusView {
  state: UserState;
  used: number;
  limit: number;
  /** null = never expires. */
  daysLeft: number | null;
  /** Days of validity that start on the first connect, when not started yet. */
  holdDays: number;
  /** Epoch ms of the next reset, 0 = none. */
  nextReset: number;
  lastSeen: number;
}

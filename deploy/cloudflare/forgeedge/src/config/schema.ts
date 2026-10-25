/**
 * ForgeEdge's entire runtime configuration.
 *
 * DESIGN RULE: no required dashboard environment variables. Everything below
 * lives in KV (optionally mirrored to D1) and is editable from the panel. The
 * only thing the operator must keep is the secure path, which is minted on first
 * boot and can be regenerated from the panel.
 */

export const CONFIG_VERSION = 1;

/** KV keys. Namespaced so a shared namespace stays legible. */
export const KV_KEYS = {
  config: 'forgeedge:config',
  secrets: 'forgeedge:secrets',
  feed: 'forgeedge:feed',
  warp: 'forgeedge:warp',
  cleanIPs: 'forgeedge:cleanips',
  external: 'forgeedge:external',
  updateCheck: 'forgeedge:update',
  /** Local user accounts (accounts/users.ts). */
  users: 'forgeedge:users',
  /** A compact index of the feed's users, built on push or pull (accounts/directory.ts). */
  feedidx: 'forgeedge:feedidx',
  /** Folded usage, written only by the fold (accounts/fold.ts). */
  usage: 'forgeedge:usage',
  /** Per-isolate usage parts, `<prefix><YYYYMMDD>:<isolate>` (accounts/usage.ts). */
  acctPrefix: 'forgeedge:acct:',
  /** Outbound health map (protocols/probe_outbound.ts), written by the cron. */
  health: 'forgeedge:health',
} as const;

export type ProxyIPMode = 'off' | 'proxyip' | 'nat64';
export type ExitMode = 'off' | 'socks5' | 'http';
export type FragmentPacket = 'tlshello' | '1-1' | '1-2' | '1-3' | '1-5';
export type LogLevel = 'none' | 'warning' | 'error' | 'info' | 'debug';

export interface XrayUDPNoise {
  type: 'rand' | 'str' | 'base64' | 'hex' | 'array';
  packet: string;
  delay: string;
  count: number;
}

/** Everything the routing rulesets can be toggled by (spec: §6 routing rulesets). */
export interface RoutingConfig {
  bypassLAN: boolean;
  bypassIran: boolean;
  bypassChina: boolean;
  bypassRussia: boolean;
  /** "sanctioned domains" — services that geo-block Iran and must exit locally. */
  bypassSanctions: boolean;
  blockQUIC: boolean;
  blockAds: boolean;
  blockMalware: boolean;
  blockPhishing: boolean;
  blockCryptominers: boolean;
  blockPorn: boolean;
  customBypassRules: string[];
  customBypassSanctionRules: string[];
  customBlockRules: string[];
}

/** A ForgePanel VPS node reachable for Backend Mode. */
export interface BackendConfig {
  /** Master switch. When off the Worker terminates VLESS/Trojan itself. */
  enabled: boolean;
  /** `https://node.example.com/forgeedge` — the WS endpoint on the user's Xray/sing-box VPS. */
  url: string;
  /**
   * A pool of backend endpoints (one per server). When non-empty it replaces
   * `url`: each client is pinned to one server and fails over to the next.
   */
  urls: string[];
  /** 'sticky' = rendezvous-hash on client IP (even + stable); 'ordered' = as listed. */
  strategy: 'sticky' | 'ordered';
  /** Per-server upgrade timeout before trying the next one. */
  timeoutMs: number;
  /** Let the runtime splice the backend socket natively instead of a JS pump. */
  nativeRelay: boolean;
  /** Optional bearer presented to the backend's control endpoints (scan/health). */
  token: string;
  /** Fall back to edge termination if every backend refuses. Off = exits only via your servers. */
  fallbackToEdge: boolean;
}

/**
 * Bounds on how much edge-terminated traffic one client may open. Enforced in
 * `protocols/limits.ts`, which documents what these can and cannot promise —
 * notably that the accounting is per-isolate and skips Backend Mode.
 */
export interface LimitsConfig {
  /** Off means every upgrade is admitted and nothing is counted. */
  enabled: boolean;
  /** Live edge-terminated sockets allowed from one client IP. */
  perIPConcurrent: number;
  /** New edge-terminated connections per minute from one client IP (token bucket). */
  perIPNewPerMinute: number;
  /**
   * Live edge sessions allowed per user that sets no cap of its own: enforced
   * per isolate by accounts/usage.ts, never for the shared credential.
   */
  perUUIDConcurrent: number;
  /**
   * Client-to-remote bytes one connection may hold queued while its remote is
   * slower than the client. Past this, or past `ingressMaxFrames`, it is closed
   * (1009). Enforced whether or not `enabled` is on: it bounds memory, not
   * admission. See `protocols/ws.ts`.
   */
  ingressMaxBytes: number;
  /** The same bound counted in frames, for a flood of tiny ones. */
  ingressMaxFrames: number;
}

/** Per-user accounts (accounts/). */
export interface AccountsConfig {
  /**
   * The shared credential (the Worker's own UUID and Trojan password) keeps
   * working next to the per-user ones. Bot-made links are tokenless, so it is
   * on by default; it is also treated as on while there are no users at all.
   */
  sharedAccess: boolean;
  /** KV writes a day the usage parts may spend; the fold paces flushes to it. */
  usageWriteBudget: number;
}

export interface WarpConfig {
  endpoints: string[];
  remoteDNS: string;
  reservedBytes: boolean;
  bestPingInterval: number;
  /** AmneziaWG obfuscation for the "pro" variant. */
  amneziaNoiseCount: number;
  amneziaNoiseSizeMin: number;
  amneziaNoiseSizeMax: number;
  /** Xray-knocker WireGuard noise (v2rayN-PRO / MahsaNG). */
  knockerNoiseMode: string;
  knockerNoiseCountMin: number;
  knockerNoiseCountMax: number;
  knockerNoiseSizeMin: number;
  knockerNoiseSizeMax: number;
  knockerNoiseDelayMin: number;
  knockerNoiseDelayMax: number;
}

export interface FragmentConfig {
  enabled: boolean;
  packets: FragmentPacket;
  lengthMin: number;
  lengthMax: number;
  delayMin: number;
  delayMax: number;
  maxSplitMin: number;
  maxSplitMax: number;
}

export interface EdgeConfig {
  version: number;

  // --- identity handed to clients -----------------------------------------
  /** Fallback credentials used when a subscriber has no per-user credentials in the feed. */
  vlessUUID: string;
  trojanPassword: string;
  /** Salt mixed into the generated WS path so paths are stable but unguessable. */
  wsPathSalt: string;
  /** Which protocols the edge advertises. */
  protocols: ('vless' | 'trojan')[];

  // --- addressing ----------------------------------------------------------
  /** Extra hostname the Worker is also reachable on (custom domain). */
  customDomain: string;
  httpPorts: number[];
  httpsPorts: number[];
  /** Ports actually advertised in the subscription. */
  ports: number[];
  enableIPv6: boolean;
  enableTFO: boolean;
  fingerprint: string;

  // --- clean IPs / CDN fronting -------------------------------------------
  cleanIPs: string[];
  /** Remote lists merged into cleanIPs by the scheduled refresh. */
  cleanIPSources: string[];
  cleanIPRefresh: boolean;
  /** How many fresh random Cloudflare edge IPs to mint each refresh (0 = none). */
  cleanIPRandomCount: number;
  /**
   * Clean IPs per subscription fetch, the manual ones included; the rest are
   * drawn from the refreshed store (cleanip/sample.ts). 0 = every address.
   */
  cleanIPPerSub: number;
  /** How the stored IPs are drawn when cleanIPPerSub is set. */
  cleanIPRotate: 'off' | 'fetch' | 'daily';
  /** Other subscription URLs whose configs are merged into this one (aggregator). */
  externalSubs: string[];
  customCdnAddrs: string[];
  customCdnHost: string;
  customCdnSni: string;

  // --- outbound path -------------------------------------------------------
  proxyIPMode: ProxyIPMode;
  proxyIPs: string[];
  nat64Prefixes: string[];
  /**
   * Also refuse outbound 465/587 (mail submission). Port 25 is refused always;
   * see protocols/dialguard.ts.
   */
  blockMailSubmission: boolean;
  backend: BackendConfig;
  limits: LimitsConfig;
  /** Chain proxy URI (vless/trojan/ss/socks/http) that fixes the exit IP. */
  chainProxy: string;
  /**
   * Dial every stream through the operator's own SOCKS5 or HTTP CONNECT proxy
   * (`exit`), so destinations see that host's IP rather than Cloudflare's.
   * 'off' dials direct. If the exit cannot be reached, the proxyIP/NAT64 retry
   * above still runs, unless `exitStrict`. See protocols/exit.ts.
   */
  exitMode: ExitMode;
  /**
   * The exit: socks5://, http://, https:// (TLS to the proxy), tg://socks?…,
   * t.me/socks?…, or a bare host:port of the `exitMode` kind. Its credentials
   * are masked when the config is read back (panel/handler.ts).
   */
  exit: string;
  /**
   * The exit or nothing: when it fails (or is marked dead), the connection is
   * closed instead of leaving through the proxyIP/NAT64 race, so destinations
   * only ever see the exit's IP. Off keeps users connected another way.
   */
  exitStrict: boolean;
  /**
   * Probe every relay, NAT64 prefix and the exit on the cron and keep the
   * result (one KV write a run), so the retry race skips the dead ones.
   */
  outboundHealthCron: boolean;

  // --- obfuscation emitted into client configs ----------------------------
  fragment: FragmentConfig;
  udpNoises: XrayUDPNoise[];
  /**
   * What a subscription URL without `?patt=` serves: plain configs, the
   * patterniha variant (fp=unsafe + cipher suites + two-stage TLS fragment, needs
   * Xray core >= 26.6.22), or both side by side. `?patt=` always overrides it.
   */
  subPattern: 'off' | 'only' | 'both';
  /**
   * Also accept and advertise XHTTP (stream-one: one long HTTP/2 POST) next to
   * WebSocket, for VLESS on the TLS ports. Xray-based clients only; sing-box
   * and Clash subscriptions skip these entries.
   */
  xhttp: boolean;
  enableECH: boolean;
  echServerName: string;

  // --- DNS -----------------------------------------------------------------
  remoteDNS: string;
  localDNS: string;
  antiSanctionDNS: string;
  /** Upstream the Worker's own /dns-query proxies to. */
  dohUpstream: string;
  fakeDNS: boolean;

  routing: RoutingConfig;
  warp: WarpConfig;

  // --- subscription --------------------------------------------------------
  subTitle: string;
  /** Remark styling for the edge's own nodes: 'fancy' (emoji, default) or 'plain'. */
  remarkStyle: 'fancy' | 'plain';
  /** Brand shown in each remark (default 'ForgeEdge'). */
  remarkPrefix: string;
  bestPingInterval: number;
  /** Pull the canonical node feed from the ForgePanel VPS on a schedule. */
  feedPullURL: string;
  feedPullToken: string;

  // --- panel ---------------------------------------------------------------
  /** Host served for any unmatched path, so a scanner sees a real site. */
  fallbackHost: string;
  logLevel: LogLevel;
  telegramBotToken: string;
  telegramUserID: string;
  /** Check GitHub for a newer ForgeEdge release on the cron trigger. */
  autoUpdateCheck: boolean;
  updateRepo: string;

  // --- accounts --------------------------------------------------------------
  /**
   * Server-managed: changes whenever the users or the feed index change, so
   * every isolate knows to rebuild its user maps. '' = users never existed,
   * and then nothing about accounts costs a KV operation.
   */
  usersRev: string;
  accounts: AccountsConfig;
}

/** Secrets, kept in a separate KV key so a config export never leaks them. */
export interface EdgeSecrets {
  /** COMPULSORY random path gating the panel and every subscription URL. */
  securePath: string;
  /** HMAC key for panel session cookies. */
  sessionKey: string;
  /** Bearer the ForgePanel VPS presents when pushing the canonical feed. */
  feedPushToken: string;
  /**
   * Salted PBKDF2-SHA256 in a self-describing string (common/password.ts); an
   * older plain salted SHA-256 still verifies and is upgraded on the next
   * sign-in. Empty until first setup.
   */
  adminSalt: string;
  adminHash: string;
  createdAt: string;
  rotatedAt: string;
}

export const DEFAULT_ROUTING: RoutingConfig = {
  bypassLAN: true,
  bypassIran: true,
  bypassChina: false,
  bypassRussia: false,
  bypassSanctions: true,
  blockQUIC: false,
  blockAds: false,
  blockMalware: true,
  blockPhishing: true,
  blockCryptominers: false,
  blockPorn: false,
  customBypassRules: [],
  customBypassSanctionRules: [],
  customBlockRules: [],
};

/**
 * Generous enough never to bite a real subscriber — a phone opens tens of
 * sockets and reconnects in bursts when a network changes — and tight enough
 * that a single host cannot use the Worker as an open relay.
 */
export const DEFAULT_LIMITS: LimitsConfig = {
  enabled: true,
  perIPConcurrent: 64,
  perIPNewPerMinute: 120,
  perUUIDConcurrent: 32,
  // A quarter of the isolate's 128 MB: room for a burst, and still several
  // stalled uploads short of taking every session in the isolate down with it.
  ingressMaxBytes: 32 * 1024 * 1024,
  ingressMaxFrames: 4096,
};

export const DEFAULT_ACCOUNTS: AccountsConfig = {
  sharedAccess: true,
  // Leaves most of the free plan's 1,000 writes a day to settings, the feed and
  // the cron; one Worker per account is the common case.
  usageWriteBudget: 300,
};

/** Accepted ranges for the ingress cap; the isolate's memory is the ceiling. */
export const INGRESS_BOUNDS = {
  bytes: [1024 * 1024, 128 * 1024 * 1024],
  frames: [64, 65536],
} as const;

export const DEFAULT_WARP: WarpConfig = {
  endpoints: ['engage.cloudflareclient.com:2408'],
  remoteDNS: '1.1.1.1',
  reservedBytes: true,
  bestPingInterval: 30,
  amneziaNoiseCount: 5,
  amneziaNoiseSizeMin: 50,
  amneziaNoiseSizeMax: 100,
  knockerNoiseMode: 'quic',
  knockerNoiseCountMin: 10,
  knockerNoiseCountMax: 15,
  knockerNoiseSizeMin: 5,
  knockerNoiseSizeMax: 10,
  knockerNoiseDelayMin: 1,
  knockerNoiseDelayMax: 1,
};

export const DEFAULT_FRAGMENT: FragmentConfig = {
  enabled: false,
  packets: 'tlshello',
  lengthMin: 100,
  lengthMax: 200,
  delayMin: 1,
  delayMax: 1,
  maxSplitMin: 0,
  maxSplitMax: 0,
};

/**
 * Cloudflare's TLS-terminating ports. A Worker is reachable on all of these, and
 * spreading a subscription across them is the cheapest way to survive a
 * port-specific block.
 */
export const CF_HTTPS_PORTS = [443, 8443, 2053, 2083, 2087, 2096];
export const CF_HTTP_PORTS = [80, 8080, 2052, 2082, 2086, 2095, 8880];

export function defaultConfig(): EdgeConfig {
  return {
    version: CONFIG_VERSION,
    vlessUUID: '',
    trojanPassword: '',
    wsPathSalt: '',
    protocols: ['vless', 'trojan'],

    customDomain: '',
    httpPorts: [...CF_HTTP_PORTS],
    httpsPorts: [...CF_HTTPS_PORTS],
    // Spread across every Cloudflare TLS port, not just 443. When an Iranian ISP
    // throttles or blocks 443, the client's best-ping group still has 2053/2087/
    // 8443/etc. to fall back to. The list is de-duped and port-filtered downstream.
    ports: [...CF_HTTPS_PORTS],
    enableIPv6: false,
    enableTFO: false,
    fingerprint: 'chrome',

    cleanIPs: [],
    cleanIPSources: [],
    cleanIPRefresh: true,
    // ~30% of random CF-range IPs are live HTTP edges; mint 10 so a handful land
    // and the client's best-ping group can pick them (the dead ones are skipped).
    cleanIPRandomCount: 10,
    // Off: an update must not change a subscription nobody touched.
    cleanIPPerSub: 0,
    // Daily rather than per fetch: clients auto-update every few hours, and a
    // list that reshuffles each time drops the config the user picked. A draw
    // per day and per subscriber still spreads a family over the pool and
    // rotates a blocked set out by the next day.
    cleanIPRotate: 'daily',
    externalSubs: [],
    customCdnAddrs: [],
    customCdnHost: '',
    customCdnSni: '',

    // proxyIP/NAT64 is the escape hatch for the CF→CF refusal — a Worker's
    // connect() to a Cloudflare IP is refused, so Cloudflare-hosted destinations
    // (ChatGPT, Railway, Discord, a large slice of the modern web) are otherwise
    // unreachable through the edge and the tunnel just drops them.
    //
    // NAT64 is on by DEFAULT here because it is the only fix that needs no
    // server of your own: the Worker dials an IPv6 literal that a PUBLIC NAT64
    // gateway translates back to the real IPv4. The old objection — a single
    // gateway answers ~25% of the time and hangs ~19s otherwise — no longer
    // applies: the retry now fans the destination across ALL prefixes below and
    // WALKS them, keeping whichever returns bytes first and abandoning a silent
    // gateway after a short first-byte deadline (see outbound.ts). A dead
    // gateway costs ~4s, not 19s; a live one wins. Which gateway is live depends
    // on the Worker's own edge location, so the list is deliberately broad.
    //
    // For rock-solid reliability, still prefer an SNI-routing relay you run
    // yourself: set `proxyIPMode: 'proxyip'` and `proxyIPs: ['<host>:<port>']`.
    proxyIPMode: 'nat64',
    proxyIPs: [],
    nat64Prefixes: [
      '[2a01:4f9:c010:3f02:64::]', // verified reachable 2026-09-18
      '[2602:fc59:11:64::]',
      '[2602:fc59:b0:64::]',
      '[2a00:1098:2b::]',
      '[2a00:1098:2c::]',
      '[2a09:11c0:f1:bbf0::]',
      '[2a02:898:146:64::]',
    ],
    blockMailSubmission: false,
    backend: {
      // nativeRelay on by default: measured live (2026-10-01, same backend,
      // interleaved) 0.524 s vs 0.601 s per new connection against the JS pump,
      // equal throughput, and near-zero Worker CPU per frame.
      enabled: false, url: '', urls: [], strategy: 'sticky', timeoutMs: 4000,
      nativeRelay: true, token: '', fallbackToEdge: true,
    },
    limits: { ...DEFAULT_LIMITS },
    chainProxy: '',
    exitMode: 'off',
    exit: '',
    exitStrict: false,
    outboundHealthCron: true,

    fragment: { ...DEFAULT_FRAGMENT },
    udpNoises: [{ type: 'rand', packet: '50-100', delay: '1-5', count: 5 }],
    subPattern: 'off',
    xhttp: true,
    enableECH: false,
    echServerName: '',

    remoteDNS: 'https://8.8.8.8/dns-query',
    localDNS: '8.8.8.8',
    antiSanctionDNS: '178.22.122.100',
    dohUpstream: 'https://cloudflare-dns.com/dns-query',
    fakeDNS: false,

    routing: { ...DEFAULT_ROUTING },
    warp: { ...DEFAULT_WARP },

    subTitle: 'ForgeEdge',
    remarkStyle: 'fancy',
    remarkPrefix: 'ForgeEdge',
    bestPingInterval: 30,
    feedPullURL: '',
    feedPullToken: '',

    fallbackHost: '',
    logLevel: 'warning',
    telegramBotToken: '',
    telegramUserID: '',
    autoUpdateCheck: true,
    updateRepo: 'forgepanel/forgepanel',

    usersRev: '',
    accounts: { ...DEFAULT_ACCOUNTS },
  };
}

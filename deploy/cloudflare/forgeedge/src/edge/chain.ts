/**
 * Chain proxy: parse an operator-supplied share link into a canonical Node so it
 * can be emitted as a client-side dialer in front of every edge entry.
 *
 * WHY it exists: the Worker's exit IP is a Cloudflare IP, chosen by Cloudflare,
 * different on every colo. Services that geo-fence, rate-limit, or ban
 * datacentre ranges see that IP, not the user's. Chaining pins the exit to a
 * host the operator controls, so the visible IP is stable and theirs.
 *
 * The chain runs in the CLIENT (`dialerProxy` in Xray, `detour` in sing-box,
 * `dialer-proxy` in mihomo). The Worker-side counterpart is the exit
 * (`exitMode`/`exit`, protocols/exit.ts), which shares the plain-proxy link
 * parser below.
 */

import type { Node, Protocol } from '../model/node';
import { normalize } from '../model/normalize';
import { b64DecodeUtf8, b64AnyDecode } from '../common/encoding';
import { isDomain, isIPv4, ipv6ToGroups, parseHostPort } from '../common/net';

const TD = new TextDecoder();

/**
 * Supported chain schemes beyond the plain proxies parseProxyLink takes
 * (socks, socks5, http, https, tg, bare host:port); anything else is rejected.
 */
const SCHEMES: Record<string, Protocol> = {
  vless: 'vless',
  vmess: 'vmess',
  trojan: 'trojan',
  ss: 'shadowsocks',
  shadowsocks: 'shadowsocks',
};

export class ChainParseError extends Error {}

/** An upstream SOCKS5 or HTTP CONNECT proxy: what the exit dialer and the chain parser share. */
export interface ProxyLink {
  kind: 'socks5' | 'http';
  /** A domain, an IPv4 literal, or an IPv6 literal without brackets. */
  host: string;
  port: number;
  username?: string;
  password?: string;
  /** https://: the hop to the proxy itself runs over TLS. */
  tls: boolean;
  remark?: string;
}

const PROXY_SCHEMES: Record<string, { kind: ProxyLink['kind']; tls: boolean; port: number }> = {
  socks: { kind: 'socks5', tls: false, port: 1080 },
  socks5: { kind: 'socks5', tls: false, port: 1080 },
  http: { kind: 'http', tls: false, port: 80 },
  https: { kind: 'http', tls: true, port: 443 },
};

const TELEGRAM_HOSTS = new Set(['t.me', 'www.t.me', 'telegram.me', 'telegram.dog']);

const validPort = (n: number) => Number.isInteger(n) && n >= 1 && n <= 65535;

/**
 * Parse the plain-proxy forms people paste: socks://, socks5://, http:// and
 * https:// links, Telegram's tg://socks?server=&port=&user=&pass= and
 * https://t.me/socks?… share links, and a bare host:port (or user:pass@host:port),
 * which is `bareAs` (SOCKS5 unless the caller knows better).
 *
 * Returns null when `raw` is none of these (a vless://… link, say), and throws
 * ChainParseError when it is one of them but malformed. Pure, so validation
 * can pre-flight it.
 */
export function parseProxyLink(raw: string, bareAs: ProxyLink['kind'] = 'socks5'): ProxyLink | null {
  const s = raw.trim();
  if (!s) return null;
  if (!s.includes('://')) return parseBare(s, bareAs);

  let url: URL;
  try { url = new URL(s); } catch { return null; }
  const scheme = url.protocol.replace(':', '').toLowerCase();

  // Before the scheme table: https://t.me/socks?… is a link TO a SOCKS5 proxy,
  // not an HTTPS proxy at t.me:443.
  if (scheme === 'tg' || ((scheme === 'https' || scheme === 'http') && TELEGRAM_HOSTS.has(url.hostname.toLowerCase()))) {
    return parseTelegram(url, scheme === 'tg');
  }

  const def = PROXY_SCHEMES[scheme];
  if (!def) return null;
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (!host) throw new ChainParseError('proxy link has no host');
  const port = url.port ? Number(url.port) : def.port;
  if (!validPort(port)) throw new ChainParseError(`proxy link has an invalid port "${url.port}"`);

  const link: ProxyLink = { kind: def.kind, host, port, tls: def.tls };
  // Either base64(user:pass)@ or plain user:pass@ — both are in the wild.
  const rawUser = decodeURIComponent(url.username);
  const rawPass = decodeURIComponent(url.password);
  if (rawUser && !rawPass) {
    try {
      const decoded = TD.decode(b64AnyDecode(rawUser));
      const idx = decoded.indexOf(':');
      if (idx >= 0) { link.username = decoded.slice(0, idx); link.password = decoded.slice(idx + 1); }
      else link.username = rawUser;
    } catch {
      link.username = rawUser;
    }
  } else if (rawUser || rawPass) {
    link.username = rawUser;
    link.password = rawPass;
  }
  if (url.hash) link.remark = decodeURIComponent(url.hash.slice(1));
  return link;
}

function parseTelegram(url: URL, tg: boolean): ProxyLink {
  const what = (tg ? url.hostname : url.pathname.replace(/^\/+|\/+$/g, '')).toLowerCase();
  if (what === 'proxy') throw new ChainParseError('an MTProto proxy link is not a SOCKS5 or HTTP proxy');
  if (what !== 'socks') throw new ChainParseError(`a Telegram "${what}" link is not a proxy link`);
  const q = url.searchParams;
  const host = (q.get('server') ?? '').trim().replace(/^\[|\]$/g, '');
  if (!host) throw new ChainParseError('Telegram proxy link has no server');
  const port = Number(q.get('port') ?? '');
  if (!validPort(port)) throw new ChainParseError('Telegram proxy link has no valid port');
  const link: ProxyLink = { kind: 'socks5', host, port, tls: false };
  if (q.get('user')) link.username = q.get('user')!;
  if (q.get('pass')) link.password = q.get('pass')!;
  return link;
}

const BARE = /^(?:(?<user>[^:@\s]*)(?::(?<pass>[^@\s]*))?@)?(?:\[(?<v6>[0-9a-f:.]+)\]|(?<host>[^\s:@/[\]]+)):(?<port>\d{1,5})$/i;

function parseBare(s: string, kind: ProxyLink['kind']): ProxyLink | null {
  const m = s.match(BARE);
  if (!m?.groups) return null;
  const { user, pass, v6, host: name, port } = m.groups;
  const host = v6 ?? name;
  if (v6 ? !ipv6ToGroups(v6) : !(isDomain(host) || isIPv4(host))) return null;
  if (!validPort(Number(port))) throw new ChainParseError(`proxy has an invalid port "${port}"`);
  const link: ProxyLink = { kind, host, port: Number(port), tls: false };
  if (user) link.username = user;
  if (pass) link.password = pass;
  return link;
}

/** The exit to dial through, from `exitMode` and `exit`: null when off or unusable. */
export function exitLink(mode: string, raw: string): ProxyLink | null {
  if (mode !== 'socks5' && mode !== 'http') return null;
  try {
    const link = parseProxyLink(raw, mode);
    return link && link.kind === mode ? link : null;
  } catch {
    return null;
  }
}

/** What stands in for a credential when a config is shown (see maskProxyLink). */
export const MASK = '••••';

/**
 * The same link with its credentials replaced by MASK, for showing a config:
 * userinfo, Telegram user/pass parameters, or a whole vmess:// body. A link
 * with no credentials comes back unchanged.
 */
export function maskProxyLink(raw: string): string {
  const s = raw.trim();
  if (!s) return raw;
  if (/^vmess:\/\//i.test(s)) return `vmess://${MASK}`;
  const masked = s.replace(/([?&](?:user|pass)=)[^&#]+/gi, `$1${MASK}`);
  const start = masked.includes('://') ? masked.indexOf('://') + 3 : 0;
  const rest = masked.slice(start);
  const end = rest.search(/[/?#]/);
  const authority = end < 0 ? rest : rest.slice(0, end);
  const at = authority.lastIndexOf('@');
  if (at < 0) return masked;
  return masked.slice(0, start) + MASK + rest.slice(at);
}

function applyQuery(node: Node, params: URLSearchParams): void {
  const type = params.get('type') ?? 'tcp';
  node.transport = { network: (type === 'raw' ? 'tcp' : type) as Node['transport']['network'] };

  const path = params.get('path');
  const host = params.get('host');
  const service = params.get('serviceName');
  if (path) node.transport.path = path;
  if (host) node.transport.host = host;
  if (service) node.transport.service_name = service;
  if (params.get('mode') === 'multi') node.transport.multi_mode = true;
  const ed = params.get('ed');
  if (ed) {
    node.transport.early_data = Number(ed) || undefined;
    node.transport.ed_header = params.get('eh') ?? 'Sec-WebSocket-Protocol';
  }
  if (params.get('headerType') === 'http') node.transport.header = { type: 'http' };

  const security = params.get('security') ?? 'none';
  if (security === 'tls' || security === 'reality') {
    node.security = {
      type: security,
      server_name: params.get('sni') ?? undefined,
      fingerprint: params.get('fp') ?? undefined,
      alpn: params.get('alpn')?.split(',').filter(Boolean),
    };
    if (params.get('allowInsecure') === '1') node.security.allow_insecure = true;
    if (security === 'reality') {
      node.security.reality = {
        public_key: params.get('pbk') ?? '',
        short_id: params.get('sid') ?? undefined,
        spider_x: params.get('spx') ?? undefined,
      };
    }
  } else {
    node.security = { type: 'none' };
  }
}

/** Parse a `vmess://` base64-JSON link into a canonical Node. */
function parseVmess(raw: string): Node {
  const json = JSON.parse(b64DecodeUtf8(raw.slice('vmess://'.length))) as Record<string, string>;
  const node: Node = {
    protocol: 'vmess',
    address: json.add ?? '',
    port: Number(json.port ?? 0),
    uuid: json.id ?? '',
    encryption: json.scy || 'auto',
    remark: json.ps,
    transport: { network: (json.net === 'kcp' ? 'kcp' : json.net || 'tcp') as Node['transport']['network'] },
    security: { type: 'none' },
  };
  if (json.host) node.transport.host = json.host;
  if (json.path) {
    if (node.transport.network === 'grpc') node.transport.service_name = json.path;
    else node.transport.path = json.path;
  }
  if (json.type === 'http') node.transport.header = { type: 'http' };
  if (json.tls === 'tls' || json.tls === 'reality') {
    node.security = {
      type: json.tls as 'tls' | 'reality',
      server_name: json.sni || undefined,
      fingerprint: json.fp || undefined,
      alpn: json.alpn ? json.alpn.split(',').filter(Boolean) : undefined,
    };
    if (json.tls === 'reality') {
      node.security.reality = { public_key: json.pbk ?? '', short_id: json.sid || undefined };
    }
  }
  return normalize(node);
}

/** Parse any supported chain-proxy share link into a canonical Node. */
export function parseChainProxy(uri: string): Node {
  const trimmed = uri.trim();
  if (!trimmed) throw new ChainParseError('empty chain proxy URI');
  if (trimmed.startsWith('vmess://')) return parseVmess(trimmed);

  const proxy = parseProxyLink(trimmed);
  if (proxy) return proxyNode(proxy);

  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new ChainParseError(`chain proxy is not a URL: ${trimmed.slice(0, 40)}`);
  }

  const scheme = url.protocol.replace(':', '').toLowerCase();
  const protocol = SCHEMES[scheme];
  if (!protocol) throw new ChainParseError(`unsupported chain proxy scheme "${scheme}"`);

  const { host, port } = parseHostPort(url.host, true);
  const node: Node = {
    protocol,
    address: host,
    port: port || Number(url.port) || 443,
    remark: url.hash ? decodeURIComponent(url.hash.slice(1)) : 'Chain proxy',
    transport: { network: 'tcp' },
    security: { type: 'none' },
  };

  switch (protocol) {
    case 'vless':
      node.uuid = decodeURIComponent(url.username);
      node.encryption = url.searchParams.get('encryption') ?? 'none';
      if (url.searchParams.get('flow')) node.flow = url.searchParams.get('flow')!;
      applyQuery(node, url.searchParams);
      break;

    case 'trojan':
      node.password = decodeURIComponent(url.username);
      applyQuery(node, url.searchParams);
      break;

    case 'shadowsocks': {
      // SIP002 userinfo is base64(method:password); some producers leave it plain.
      const userinfo = decodeURIComponent(url.username);
      let decoded: string;
      try { decoded = TD.decode(b64AnyDecode(userinfo)); } catch { decoded = userinfo; }
      const idx = decoded.indexOf(':');
      if (idx < 0) throw new ChainParseError('shadowsocks chain proxy has no method:password');
      node.method = decoded.slice(0, idx);
      node.password = decoded.slice(idx + 1);
      break;
    }

  }

  if (!node.address) throw new ChainParseError('chain proxy has no host');
  return normalize(node);
}

/** A plain SOCKS5/HTTP proxy link as a chain node. */
function proxyNode(link: ProxyLink): Node {
  const address = link.host.includes(':') ? `[${link.host}]` : link.host;
  const node: Node = {
    protocol: link.kind === 'socks5' ? 'socks' : 'http',
    address,
    port: link.port,
    remark: link.remark || 'Chain proxy',
    transport: { network: 'tcp' },
    security: link.tls ? { type: 'tls', server_name: address } : { type: 'none' },
  };
  if (link.username) node.username = link.username;
  if (link.password) node.password = link.password;
  return normalize(node);
}

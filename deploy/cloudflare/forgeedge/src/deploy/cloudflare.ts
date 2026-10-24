/**
 * Cloudflare API operations the panel exposes: reporting where this Worker (or
 * Pages project) is deployed and whether a newer release exists. Read-only, on
 * purpose — every write stays on the panel host, where `forgectl edge` and the
 * panel's own deploy routes use a token for one invocation and never store it.
 *
 * CREDENTIAL POLICY. There are two ways to authorise a deploy, and they are NOT
 * equivalent:
 *
 *   OAuth (preferred) — `forgectl edge deploy` runs a PKCE flow against
 *     dash.cloudflare.com and holds the resulting token on the operator's own
 *     machine. Nothing is ever written into the Worker. This is the default and
 *     the only flow that needs no long-lived secret anywhere.
 *
 *   Self-manage — `--self-manage` (or the panel's own checkbox) binds the
 *     account credential into the Worker as `CF_API_TOKEN` + `CF_ACCOUNT_ID`,
 *     which is what the functions below read. A token stored in a Worker binding
 *     is readable by anyone who can deploy to that account, so it is opt-in, off
 *     by default, and both call sites say what it costs.
 *
 * Without the binding the panel still works completely; only the Deployment
 * section is blank, and it reports exactly why.
 */

import { safeError } from '../common/http';

export interface CfCredentials {
  accountID: string;
  apiToken: string;
}

export type DeployTarget = 'workers' | 'pages';

export interface DeployStatus {
  target: DeployTarget;
  name: string;
  exists: boolean;
  /** workers.dev / pages.dev hostnames plus any custom domains. */
  hostnames: string[];
  lastDeployed?: string;
  error?: string;
}

interface CfEnvelope<T> { success: boolean; result: T; errors?: { message: string }[] }

async function cfFetch<T>(
  creds: CfCredentials, path: string, init: RequestInit = {},
): Promise<T> {
  const res = await fetch(`https://api.cloudflare.com/client/v4${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${creds.apiToken}`,
      ...(init.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...(init.headers ?? {}),
    },
  });
  const data = (await res.json()) as CfEnvelope<T>;
  if (!data.success) throw new Error(data.errors?.[0]?.message ?? `Cloudflare API returned ${res.status}`);
  return data.result;
}

// --- Workers ---------------------------------------------------------------

export async function workerDomains(creds: CfCredentials, name: string): Promise<string[]> {
  const result = await cfFetch<{ hostname: string }[]>(
    creds, `/accounts/${creds.accountID}/workers/domains?service=${encodeURIComponent(name)}`);
  return result.map((r) => r.hostname);
}

// --- Pages -----------------------------------------------------------------

export async function pagesDomains(creds: CfCredentials, project: string): Promise<string[]> {
  const result = await cfFetch<{ name: string }[]>(
    creds, `/accounts/${creds.accountID}/pages/projects/${project}/domains`);
  return result.map((r) => r.name);
}

// --- Status ----------------------------------------------------------------

export async function status(
  creds: CfCredentials, target: DeployTarget, name: string,
): Promise<DeployStatus> {
  const out: DeployStatus = { target, name, exists: false, hostnames: [] };
  try {
    if (target === 'workers') {
      await cfFetch(creds, `/accounts/${creds.accountID}/workers/scripts/${name}`);
      out.exists = true;
      out.hostnames = await workerDomains(creds, name);
    } else {
      const project = await cfFetch<{ subdomain: string; latest_deployment?: { created_on: string } }>(
        creds, `/accounts/${creds.accountID}/pages/projects/${name}`);
      out.exists = true;
      out.hostnames = [project.subdomain, ...(await pagesDomains(creds, name))];
      out.lastDeployed = project.latest_deployment?.created_on;
    }
  } catch (e) {
    out.error = safeError(e);
  }
  return out;
}

// --- Update check ----------------------------------------------------------

export interface UpdateInfo {
  current: string;
  latest: string;
  updateAvailable: boolean;
  releaseURL?: string;
  checkedAt: string;
}

/**
 * Daily update check against GitHub Releases. Deliberately read-only: it reports
 * that a newer release exists and links to it. ForgeEdge NEVER fetches and
 * self-executes a remote script — a Worker that rewrites its own code from the
 * internet is a supply-chain compromise waiting to happen, and the operator
 * loses the ability to see the diff before it runs.
 */
/** True when dotted version `a` is newer than `b` ("1.10.0" > "1.9.3"). */
export function newerVersion(a: string, b: string): boolean {
  const pa = a.split('.').map((p) => parseInt(p, 10) || 0);
  const pb = b.split('.').map((p) => parseInt(p, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d > 0;
  }
  return false;
}

export interface UpdateView {
  updateAvailable: boolean;
  latest: string;
  /** Only ever a github.com https link: the panel puts it in an href. */
  releaseURL?: string;
  checkedAt: string;
}

/**
 * The stored update check, re-judged against the version running now.
 *
 * The stored `updateAvailable` was computed against whatever was running when
 * the check ran; after the bot uploads a newer bundle onto the same KV it would
 * keep advertising an update that is already installed. Everything is checked
 * on the way out because KV is outside this code's control.
 */
export function cachedUpdateView(info: Partial<UpdateInfo> | null, running: string): UpdateView | null {
  if (!info || typeof info !== 'object') return null;
  const latest = typeof info.latest === 'string' && /^[0-9A-Za-z.+-]{1,40}$/.test(info.latest) ? info.latest : '';
  if (!latest) return null;
  const url = typeof info.releaseURL === 'string' && info.releaseURL.length <= 300
    && /^https:\/\/github\.com\/[\w.\-/]+$/.test(info.releaseURL) ? info.releaseURL : undefined;
  return {
    updateAvailable: newerVersion(latest.replace(/^v/, ''), running),
    latest,
    releaseURL: url,
    checkedAt: typeof info.checkedAt === 'string' ? info.checkedAt.slice(0, 40) : '',
  };
}

export async function checkForUpdate(repo: string, current: string): Promise<UpdateInfo> {
  const checkedAt = new Date().toISOString();
  try {
    const res = await fetch(`https://api.github.com/repos/${repo}/releases/latest`, {
      headers: { 'User-Agent': 'ForgeEdge', Accept: 'application/vnd.github+json' },
    });
    if (!res.ok) return { current, latest: current, updateAvailable: false, checkedAt };
    const rel = (await res.json()) as { tag_name?: string; html_url?: string };
    const latest = (rel.tag_name ?? '').replace(/^v/, '');
    return {
      current,
      latest: latest || current,
      updateAvailable: !!latest && latest !== current,
      releaseURL: rel.html_url,
      checkedAt,
    };
  } catch {
    return { current, latest: current, updateAvailable: false, checkedAt };
  }
}

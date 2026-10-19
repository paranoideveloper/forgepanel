/**
 * Mirror of Go `model.Transport.LinkPath` (internal/protocol/model/earlydata.go)
 * — keep the two in lockstep; the golden test enforces byte equality.
 *
 * The transport path as share links and Xray client configs must carry it. For
 * WebSocket with early data it appends `ed=<n>`: Xray-core only learns about
 * 0-RTT from that query parameter (it strips it before dialing and ignores
 * v2fly's maxEarlyData/earlyDataHeaderName), and the v2rayN link format has no
 * other field for it. Only the standard Sec-WebSocket-Protocol header can be
 * expressed this way.
 */
import type { Transport } from './node';

export function linkPath(t: Transport): string {
  const path = t.path ?? '';
  const ed = t.early_data ?? 0;
  if (t.network !== 'ws' || ed <= 0) return path;
  if (t.ed_header && t.ed_header.toLowerCase() !== 'sec-websocket-protocol') return path;
  const base = path || '/';
  const q = base.indexOf('?');
  if (q >= 0) {
    if (new URLSearchParams(base.slice(q + 1)).has('ed')) return base;
    return `${base}&ed=${ed}`;
  }
  return `${base}?ed=${ed}`;
}

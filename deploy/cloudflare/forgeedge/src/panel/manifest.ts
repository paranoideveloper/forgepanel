/**
 * What makes the panel installable as an app: a web app manifest and its icon.
 *
 * Served ONLY under the secure path, never at the root. `/manifest.webmanifest`
 * and `/favicon.ico` are among the first things a scanner asks a host for, and
 * a distinctive answer there would name this Worker to anyone who asked — the
 * root has to stay indistinguishable from the decoy. Under the secure path they
 * reveal nothing the panel page itself does not.
 *
 * The icon is drawn here rather than shipped as a file: a Worker has no static
 * assets, and the panel must not pull anything from a CDN (it has to load from
 * inside Iran). The SVG covers browsers that take one; the PNG is for the
 * installers that do not (iOS home screens, Android launchers' maskable icons)
 * and is rasterised from the same outline on first request.
 */

/** Panel accent (ui.ts `--acc`) and page background (`--bg`). */
const ACCENT = '#1d68d8';
const ACCENT_RGB = [0x1d, 0x68, 0xd8] as const;
const BACKGROUND = '#f6f7f9';

/** Icon canvas, in pixels; the PNG is rendered at this size. */
const SIZE = 192;
/**
 * A lightning bolt, in canvas units. It stays inside the central 80% circle,
 * the part of a maskable icon no launcher's mask crops.
 */
const BOLT: readonly (readonly [number, number])[] = [[108, 30], [52, 106], [90, 106], [80, 162], [140, 82], [102, 82]];

export type AppAsset = 'manifest.webmanifest' | 'icon.svg' | 'icon.png';

const COMMON_HEADERS = { 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff' };

export function manifestJSON(securePath: string): string {
  const base = `/${securePath}`;
  return JSON.stringify({
    name: 'ForgeEdge',
    short_name: 'ForgeEdge',
    lang: 'fa',
    dir: 'rtl',
    start_url: `${base}/panel`,
    scope: `${base}/`,
    display: 'standalone',
    background_color: BACKGROUND,
    theme_color: ACCENT,
    // The PNG is listed once per purpose: one entry marked "any maskable" makes
    // some launchers crop the non-maskable rendering.
    icons: [
      { src: `${base}/icon.svg`, sizes: 'any', type: 'image/svg+xml', purpose: 'any' },
      { src: `${base}/icon.png`, sizes: `${SIZE}x${SIZE}`, type: 'image/png', purpose: 'any' },
      { src: `${base}/icon.png`, sizes: `${SIZE}x${SIZE}`, type: 'image/png', purpose: 'maskable' },
    ],
  });
}

export function iconSVG(): string {
  const d = 'M' + BOLT.map(([x, y]) => `${x} ${y}`).join(' ') + 'Z';
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${SIZE} ${SIZE}">` +
    `<rect width="${SIZE}" height="${SIZE}" rx="40" fill="${ACCENT}"/><path d="${d}" fill="#fff"/></svg>`;
}

// --- PNG ----------------------------------------------------------------------

/**
 * Fraction of each pixel the polygon covers: four sub-scanlines per row, each
 * with exact horizontal coverage, which is enough anti-aliasing for an icon.
 */
function coverage(poly: readonly (readonly [number, number])[], size: number): Float32Array {
  const cover = new Float32Array(size * size);
  const SUB = 4;
  for (let y = 0; y < size; y++) {
    for (let s = 0; s < SUB; s++) {
      const sy = y + (s + 0.5) / SUB;
      const xs: number[] = [];
      for (let i = 0; i < poly.length; i++) {
        const [x0, y0] = poly[i];
        const [x1, y1] = poly[(i + 1) % poly.length];
        if ((y0 <= sy) !== (y1 <= sy)) xs.push(x0 + ((sy - y0) / (y1 - y0)) * (x1 - x0));
      }
      xs.sort((a, b) => a - b);
      for (let k = 0; k + 1 < xs.length; k += 2) addSpan(cover, y * size, size, xs[k], xs[k + 1], 1 / SUB);
    }
  }
  return cover;
}

function addSpan(cover: Float32Array, row: number, size: number, from: number, to: number, w: number): void {
  const a = Math.max(0, Math.min(size, from));
  const b = Math.max(0, Math.min(size, to));
  if (b <= a) return;
  const ia = Math.floor(a);
  const ib = Math.floor(b);
  if (ia === ib) { cover[row + ia] += (b - a) * w; return; }
  cover[row + ia] += (ia + 1 - a) * w;
  for (let x = ia + 1; x < ib; x++) cover[row + x] += w;
  if (ib < size) cover[row + ib] += (b - ib) * w;
}

let crcTable: Uint32Array | null = null;

function crc32(bytes: Uint8Array, start: number, end: number): number {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (let i = start; i < end; i++) c = crcTable[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type: string, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, data.length);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  view.setUint32(8 + data.length, crc32(out, 4, 8 + data.length));
  return out;
}

/** zlib-wrapped deflate, which is exactly what a PNG IDAT chunk holds. */
async function zlib(data: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([data]).stream().pipeThrough(new CompressionStream('deflate'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function renderPNG(): Promise<Uint8Array> {
  const cover = coverage(BOLT, SIZE);
  const stride = 1 + SIZE * 3;
  const raw = new Uint8Array(SIZE * stride);
  for (let y = 0; y < SIZE; y++) {
    let o = y * stride;
    raw[o++] = 0; // filter type: none
    for (let x = 0; x < SIZE; x++) {
      const c = Math.min(1, cover[y * SIZE + x]);
      for (const ch of ACCENT_RGB) raw[o++] = Math.round(ch + (255 - ch) * c);
    }
  }
  // Full-bleed and opaque: iOS fills transparent corners with black, and a
  // maskable icon is cropped by the launcher, not by us.
  const ihdr = new Uint8Array(13);
  const view = new DataView(ihdr.buffer);
  view.setUint32(0, SIZE);
  view.setUint32(4, SIZE);
  ihdr.set([8, 2, 0, 0, 0], 8); // 8-bit, truecolour RGB, deflate, no filter set, no interlace
  const parts = [
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', await zlib(raw)),
    pngChunk('IEND', new Uint8Array(0)),
  ];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

// Only the finished bytes are kept between requests, never a pending promise:
// a promise settled by one request's I/O must not be awaited by another.
let pngCache: Uint8Array | null = null;

export async function iconPNG(): Promise<Uint8Array> {
  if (!pngCache) pngCache = await renderPNG();
  return pngCache;
}

export async function appAsset(name: AppAsset, securePath: string): Promise<Response> {
  if (name === 'manifest.webmanifest') {
    return new Response(manifestJSON(securePath), {
      headers: { 'Content-Type': 'application/manifest+json; charset=utf-8', 'Cache-Control': 'no-cache', ...COMMON_HEADERS },
    });
  }
  const icon = { 'Cache-Control': 'private, max-age=86400', ...COMMON_HEADERS };
  if (name === 'icon.svg') {
    return new Response(iconSVG(), { headers: { 'Content-Type': 'image/svg+xml', ...icon } });
  }
  return new Response(await iconPNG(), { headers: { 'Content-Type': 'image/png', ...icon } });
}

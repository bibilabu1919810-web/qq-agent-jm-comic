// 图像分段还原与一步直出编码引擎（v2.1 审计加固版）。
//
// 审计加固项：
// - M2：loadSharp / warmupSharp 共享同一个初始化 Promise，消除冷启动并发误报 sharp 缺失的竞态；
//       导入失败允许后续受控重试，不再永久锁死 sharpTried=true。

import crypto from 'node:crypto';

let sharpModule = null;
let sharpPromise = null;
let sharpState = 'idle'; // 'idle' | 'loading' | 'ready' | 'missing'

/** 惰性加载 sharp；并发调用共享同一 Promise，消除竞态（M2）。 */
export async function loadSharp() {
  if (sharpState === 'ready' && sharpModule) return sharpModule;
  if (!sharpPromise) {
    sharpState = 'loading';
    sharpPromise = import('sharp')
      .then((mod) => {
        sharpModule = mod.default || mod;
        sharpState = sharpModule ? 'ready' : 'missing';
        return sharpModule;
      })
      .catch(() => {
        sharpModule = null;
        sharpState = 'missing';
        sharpPromise = null; // 失败允许后续受控重试
        return null;
      });
  }
  return sharpPromise;
}

/** 仅当明确探测失败时同步返回 true；加载中乐观放行避免界面闪报错。 */
export function sharpMissing() {
  return sharpState === 'missing';
}

export async function warmupSharp() {
  const mod = await loadSharp();
  return mod !== null;
}

// ── 分段行重排核心 ─────────────────────────────────────────────────────────

export function restoreInto(data, out, W, H, C, n) {
  const rowBytes = W * C;
  const over = H % n;
  for (let i = 0; i < n; i++) {
    let move = Math.floor(H / n);
    const ySrc = H - move * (i + 1) - over;
    let yDst = move * i;
    if (i === 0) move += over;
    else yDst += over;
    if (ySrc < 0) continue;
    const srcStart = ySrc * rowBytes;
    const srcEnd = Math.min(H, ySrc + move) * rowBytes;
    const dstStart = Math.max(0, yDst) * rowBytes;
    data.copy(out, dstStart, srcStart, srcEnd);
  }
  return out;
}

export function scrambleInto(data, out, W, H, C, n) {
  const rowBytes = W * C;
  const over = H % n;
  for (let i = 0; i < n; i++) {
    let move = Math.floor(H / n);
    const ySrc = H - move * (i + 1) - over;
    let yDst = move * i;
    if (i === 0) move += over;
    else yDst += over;
    if (ySrc < 0) continue;
    const cleanStart = Math.max(0, yDst) * rowBytes;
    const cleanEnd = Math.min(H, yDst + move) * rowBytes;
    const scrambledStart = ySrc * rowBytes;
    data.copy(out, scrambledStart, cleanStart, cleanEnd);
  }
  return out;
}

export function seamRows(H, n) {
  const rows = [];
  let acc = 0;
  for (let i = 0; i < n - 1; i++) {
    acc += Math.floor(H / n) + (i === 0 ? H % n : 0);
    rows.push(acc);
  }
  return rows;
}

export function seamScore(data, W, H, C, n, bench, step = 7) {
  const rowBytes = W * C;
  const over = H % n;
  const base = Math.floor(H / n);

  const diffOfRows = (ya, yb) => {
    if (ya < 0 || yb < 0 || ya >= H || yb >= H) return null;
    const a = ya * rowBytes;
    const b = yb * rowBytes;
    let s = 0;
    let c = 0;
    for (let x = 0; x < rowBytes; x += step) {
      s += Math.abs(data[a + x] - data[b + x]);
      c++;
    }
    return c ? s / c : null;
  };

  let sum = 0;
  let cnt = 0;
  for (let i = 1; i < n; i++) {
    const ySrc = H - base * (i + 1) - over;
    const j = i - 1;
    const mPrev = base + (j === 0 ? over : 0);
    const ySrcPrev = H - base * (j + 1) - over;
    const prevSrc = ySrcPrev + mPrev - 1;
    const v = diffOfRows(prevSrc, ySrc);
    if (v !== null) { sum += v; cnt++; }
  }
  const seam = cnt ? sum / cnt : 0;
  return bench > 0 ? seam / bench : seam;
}

function typicalRowDiff(data, W, H, C, n, step = 7) {
  const rowBytes = W * C;
  const seams = new Set(seamRows(H, n).flatMap((y) => [y - 1, y, y + 1]));
  let sum = 0;
  let cnt = 0;
  for (let y = 1; y < H; y++) {
    if (seams.has(y)) continue;
    const a = (y - 1) * rowBytes;
    const b = y * rowBytes;
    let s = 0;
    let c = 0;
    for (let x = 0; x < rowBytes; x += step) {
      s += Math.abs(data[a + x] - data[b + x]);
      c++;
    }
    sum += s / c;
    cnt++;
  }
  return cnt ? sum / cnt : 1;
}

export const SEGMENT_CANDIDATES = [2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 3, 5, 7, 22];

export function detectSegments(data, W, H, C, { candidates = SEGMENT_CANDIDATES, step = 7 } = {}) {
  if (!H || H < 8) return null;
  const bench = typicalRowDiff(data, W, H, C, 2, step);
  const ratios = {};
  let bestN = 0;
  let bestV = Infinity;
  for (const n of candidates) {
    if (H < n * 3) continue;
    const v = seamScore(data, W, H, C, n, bench, step);
    if (!Number.isFinite(v)) continue;
    ratios[n] = v;
    if (v < bestV) { bestV = v; bestN = n; }
  }
  if (!bestN) return null;
  const ranked = Object.entries(ratios).sort((a, b) => a[1] - b[1]);
  const runnerUp = ranked[1] ? ranked[1][1] : Infinity;
  return {
    n: bestN,
    ratios,
    ratio: bestV,
    runnerUp,
    confidence: bestV > 0 ? runnerUp / bestV : 1
  };
}

function decideSegments(rawData, w, h, C, formulaSegs, {
  strategy = 'formula-first',
  mustRestore = null,
  forceRestore = false,
  minConfidence = 2.5,
  verifyWithSeam = false
} = {}) {
  if (mustRestore === false && !forceRestore) {
    return { segs: 0, source: 'not-scrambled-by-site', confidence: 1, anomaly: false };
  }

  const preset = Math.max(0, Number(formulaSegs) || 0);

  if (strategy === 'formula-first' && preset > 1) {
    if (verifyWithSeam && h >= preset * 3) {
      const det = detectSegments(rawData, w, h, C);
      if (det && det.n !== preset) {
        const formulaRatio = det.ratios[preset];
        if (Number.isFinite(formulaRatio) && det.ratio > 0
          && (formulaRatio / det.ratio) >= 2.8 && det.confidence >= 3.0) {
          return { segs: det.n, source: 'detected-override', confidence: det.confidence, anomaly: true };
        }
      }
    }
    return { segs: preset, source: 'formula', confidence: 99, anomaly: false };
  }

  const det = detectSegments(rawData, w, h, C);
  if (!det) {
    return { segs: 0, source: 'undetectable', confidence: 1, anomaly: false };
  }
  if (forceRestore || mustRestore === true) {
    return { segs: det.n, source: 'detected', confidence: det.confidence, anomaly: false };
  }
  if (det.confidence >= minConfidence) {
    return { segs: det.n, source: 'detected', confidence: det.confidence, anomaly: false };
  }
  return { segs: 0, source: 'not-scrambled', confidence: det.confidence, anomaly: false };
}

export async function restoreAndEncode(buf, formulaSegs, {
  format = 'jpeg',
  quality = 82,
  maxWidth = 1400,
  mustRestore = null,
  forceRestore = false,
  strategy = 'formula-first',
  verifyWithSeam = false,
  minConfidence = 2.5
} = {}) {
  const sharp = await loadSharp();
  if (!sharp) {
    throw new Error('缺少 sharp 依赖，无法还原与编码图片（请执行 npm install sharp）');
  }

  const decoded = await sharp(buf, { failOn: 'none' })
    .rotate()
    .flatten({ background: '#ffffff' })
    .toColourspace('srgb')
    .raw()
    .toBuffer({ resolveWithObject: true });

  const { width: w, height: h, channels: C } = decoded.info;
  if (!w || !h) throw new Error('图片尺寸无效，可能下载不完整');

  const plan = decideSegments(decoded.data, w, h, C, formulaSegs, {
    strategy, mustRestore, forceRestore, minConfidence, verifyWithSeam
  });

  let pixelBuf = decoded.data;
  let restored = false;
  let segs = plan.segs;
  let source = plan.source;

  if (segs > 1 && segs <= h) {
    const out = Buffer.allocUnsafe(decoded.data.length);
    restoreInto(decoded.data, out, w, h, C, segs);
    pixelBuf = out;
    restored = true;
  } else if (segs > h) {
    segs = 0;
    source = 'too-short';
  }

  let pipe = sharp(pixelBuf, { raw: { width: w, height: h, channels: C } }).toColourspace('srgb');
  if (maxWidth > 0 && w > maxWidth) {
    pipe = pipe.resize({ width: maxWidth, withoutEnlargement: true });
  }

  const fmt = String(format || 'jpeg').toLowerCase();
  if (fmt === 'webp') {
    pipe = pipe.webp({ quality });
  } else if (fmt === 'png') {
    pipe = pipe.png({ compressionLevel: 6 });
  } else {
    pipe = pipe.jpeg({ quality, mozjpeg: false });
  }

  const encoded = await pipe.toBuffer({ resolveWithObject: true });
  return {
    buf: encoded.data,
    width: encoded.info.width,
    height: encoded.info.height,
    channels: encoded.info.channels,
    restored,
    segments: restored ? segs : 0,
    segmentsSource: source,
    confidence: plan.confidence,
    anomaly: plan.anomaly,
    format: fmt === 'webp' ? 'webp' : (fmt === 'png' ? 'png' : 'jpeg')
  };
}

export async function restore(buf, num, {
  autoDetect = true, minConfidence = 2.5, mustRestore = null, forceRestore = false
} = {}) {
  const res = await restoreAndEncode(buf, num, {
    format: 'png',
    maxWidth: 0,
    mustRestore,
    forceRestore,
    strategy: 'formula-first',
    verifyWithSeam: autoDetect,
    minConfidence
  });
  return {
    buf: res.restored ? res.buf : buf,
    restored: res.restored,
    segments: res.segments,
    segmentsSource: res.segmentsSource,
    confidence: res.confidence,
    width: res.width,
    height: res.height
  };
}

export async function toJpeg(buf, { quality = 85, maxWidth = 1600 } = {}) {
  const sharp = await loadSharp();
  if (!sharp) throw new Error('缺少 sharp 依赖，无法转换图片格式');
  let pipe = sharp(buf, { failOn: 'none' })
    .rotate()
    .flatten({ background: '#ffffff' })
    .toColourspace('srgb');
  const meta = await sharp(buf, { failOn: 'none' }).metadata();
  if (maxWidth > 0 && Number(meta.width) > maxWidth) {
    pipe = pipe.resize({ width: maxWidth, withoutEnlargement: true });
  }
  const encoded = await pipe.jpeg({ quality, mozjpeg: false }).toBuffer({ resolveWithObject: true });
  return {
    buf: encoded.data,
    width: encoded.info.width,
    height: encoded.info.height,
    channels: encoded.info.channels
  };
}

export function md5(buf) {
  return crypto.createHash('md5').update(buf).digest('hex');
}

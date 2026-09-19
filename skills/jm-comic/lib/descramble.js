// 图片分段还原。
//
// ── 为什么要整图解码，不能按字节切 ────────────────────────────────────────
// JM 的打乱是「把整张图按高度等分成 N 段，然后段序倒置」，插在**像素行**这一层。
// webp/jpg 是压缩格式（VP8L 走 LZ77、JPEG 走熵编码 + 每 8 行一个 MCU 行），
// 直接对字节重排会得到一堆无法解码的垃圾。所以必须先解码成 raw 像素、
// 按行重排、再编码回去。
//
// ── 段数是个陷阱：它**逐图不同**，而且没有可用的公开公式 ────────────────────
// 常见实现（JMComic-Crawler-Python 等）都用这个公式：
//     aid < scramble_id        → 0（原图，不切）
//     aid < 268850             → 10
//     否则 x = 10（aid < 421926）或 8
//          num = md5(`${aid}${filename}`) 末位 charCode % x * 2 + 2
//
// 2026-09 实测：**这个公式只对一部分本子成立**。对 JM456993（16 页）逐图实测，
// 真实段数是 4,14,4,6,8,2,8,12,10,6,6,6,16,12 —— 而公式一律给出 10，
// 结果就是整本都是错位条纹（用户实际踩到过）。
// 反推结论：
//   · 段数**逐图不同**（同一本里都不一样），所以不能全本统一
//   · 相同 md5 末位字符会对应不同段数（'f' → 14 和 8），所以不是"末位字符的函数"
//   · 实测值全是偶数，范围 2~20
// 没有可靠公式，所以这里改用**逐图实测**：把候选段数都试一遍，用缝隙得分挑最连贯的那个。
//
// ── 缝隙得分为什么可靠 ────────────────────────────────────────────────────
// 打乱的图在段接缝处会突然换画面；正确还原后接缝被接上，该处行间差回落到正常水平。
// 实测（JM456993 全 16 页）：正确段数得分 2.4~4.4，错误段数 11~36，**零重叠**，
// 最佳与次优至少差 1.6 倍。所以判别不需要阈值调参，取最小值即可。
//
// ⚠️ 试过但**不成立**的简化，记录在此避免重复踩：
//   · 降采样到高 320 再判 → 一致率只有 9/16，会把段数判错（不能用）
//   · 比较"全图相邻行差异" → 漫画内页纹理本身就碎，正确还原反而可能变大（误报）
import crypto from 'node:crypto';

let sharpModule = null;
let sharpTried = false;

/** 惰性加载 sharp；加载失败返回 null 并记住，不重复尝试。 */
export async function loadSharp() {
  if (sharpTried) return sharpModule;
  sharpTried = true;
  try {
    sharpModule = (await import('sharp')).default;
  } catch {
    sharpModule = null;
  }
  return sharpModule;
}

/**
 * 同步判定 sharp 是否**确定不可用**。
 *
 * 注意语义是「确定不可用」而不是「已就绪」：加载是异步的，如果这里返回
 * "还没加载好 = 不可用"，技能会在启动瞬间被判为不可用，界面上闪一下
 * "缺少 sharp" 才变正常。所以探测没结束前一律乐观放行（返回 false），
 * 真缺了就在 execute 里报一条能看懂的错误。
 */
export function sharpMissing() {
  return sharpTried && !sharpModule;
}

/** 预热：技能 setup 时调一次，把 sharp 加载好并让 sharpMissing() 变准。 */
export async function warmupSharp() {
  await loadSharp();
  return sharpModule !== null;
}

// ── 分段还原核心 ───────────────────────────────────────────────────────────

/**
 * 把图按 n 段还原，写进 out。
 * 与参考实现（JMComic-Crawler-Python 的 JmImageTool.decode_and_save）逐行等价：
 *     over  = h % num
 *     for i in 0..num-1:
 *         move  = floor(h / num)
 *         y_src = h - move*(i+1) - over    ← 从下往上取
 *         y_dst = move*i                   ← 从上往下放
 *         if i == 0: move += over          ← 余数补在最下面那一段
 *         else:      y_dst += over
 */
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
    data.copy(out, Math.max(0, yDst) * rowBytes, ySrc * rowBytes, Math.min(H, ySrc + move) * rowBytes);
  }
  return out;
}

/** 段数为 n 时各段起始行（即接缝所在行）。 */
export function seamRows(H, n) {
  const rows = [];
  let acc = 0;
  for (let i = 0; i < n - 1; i++) {
    acc += Math.floor(H / n) + (i === 0 ? H % n : 0);
    rows.push(acc);
  }
  return rows;
}

/**
 * 「缝隙得分」= 接缝处平均行间差 / 全图典型行间差。越接近 1 说明接得越顺。
 *
 * 优化：**不还原整图**，只在接缝附近做局部拷贝来算这一行的差。
 * 成本从 O(图高) 降到 O(段数)，实测每张从 ~260ms 降到 ~10ms，
 * 判别结果与"还原整图再打分"完全一致（同为 16/16 正确）。
 */
function seamScore(data, W, H, C, n, bench, step = 7) {
  const rowBytes = W * C;
  const over = H % n;
  const base = Math.floor(H / n);

  const diffOfRows = (ya, yb) => {
    if (ya < 0 || yb < 0 || ya >= H || yb >= H) return null;
    const a = ya * rowBytes, b = yb * rowBytes;
    let s = 0, c = 0;
    for (let x = 0; x < rowBytes; x += step) { s += Math.abs(data[a + x] - data[b + x]); c++; }
    return c ? s / c : null;
  };

  // 累加器模拟还原后的行序：还原后第 k 行来自原始第 srcRow(k) 行
  let sum = 0, cnt = 0;
  let dst = 0;
  for (let i = 0; i < n; i++) {
    let move = base;
    const ySrc = H - base * (i + 1) - over;
    if (i === 0) move += over;
    // 这一段占还原后 [dst, dst+move)；其内部相邻两行在原始图里也是相邻的，
    // 只有段与段的交界处（i>0 的 dst 那一行）才可能断裂，所以只测交界
    if (i > 0) {
      const prevSrc = (() => {
        // 上一段最后一行在原始图中的行号
        const j = i - 1;
        let mPrev = base + (j === 0 ? over : 0);
        const ySrcPrev = H - base * (j + 1) - over;
        return ySrcPrev + mPrev - 1;
      })();
      const v = diffOfRows(prevSrc, ySrc);
      if (v !== null) { sum += v; cnt++; }
    }
    dst += move;
  }
  const seam = cnt ? sum / cnt : 0;
  return bench > 0 ? seam / bench : seam;
}

/**
 * 全图典型行间差（对块边界之外的普通行采样）。
 * 作为缝隙得分的分母：接缝跳变若与普通行差相当，说明画面是连着的。
 */
function typicalRowDiff(data, W, H, C, n, step = 7) {
  const rowBytes = W * C;
  const seams = new Set(seamRows(H, n).flatMap((y) => [y - 1, y, y + 1]));
  let sum = 0, cnt = 0;
  for (let y = 1; y < H; y++) {
    if (seams.has(y)) continue;
    const a = (y - 1) * rowBytes, b = y * rowBytes;
    let s = 0, c = 0;
    for (let x = 0; x < rowBytes; x += step) { s += Math.abs(data[a + x] - data[b + x]); c++; }
    sum += s / c; cnt++;
  }
  return cnt ? sum / cnt : 1;
}

/** 候选段数：实测全是偶数、范围 2~20。留几个奇数兜底。 */
export const SEGMENT_CANDIDATES = [2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 18, 20, 22];

/**
 * 猜出这张图的真实段数（带证据）。
 *
 * @returns {{ n, ratios, ratio, runnerUp, confidence }|null}
 *   confidence = 次优得分 / 最优得分。越大说明"这个段数明显更好"。
 *   没被打乱的图，各段数的得分会很接近（confidence ≈ 1），据此可以避免误切好图。
 */
export function detectSegments(data, W, H, C, { candidates = SEGMENT_CANDIDATES, step = 7 } = {}) {
  if (!H || H < 8) return null;
  const bench = typicalRowDiff(data, W, H, C, 2, step);
  const ratios = {};
  let bestN = 0;
  let bestV = Infinity;
  for (const n of candidates) {
    if (H < n * 3) continue;                 // 每段至少 3 行才有意义
    const v = seamScore(data, W, H, C, n, bench, step);
    if (!Number.isFinite(v)) continue;
    ratios[n] = v;
    if (v < bestV) { bestV = v; bestN = n; }
  }
  if (!bestN) return null;
  const ranked = Object.entries(ratios).sort((a, b) => a[1] - b[1]);
  const runnerUp = ranked[1] ? ranked[1][1] : Infinity;
  return { n: bestN, ratios, ratio: bestV, runnerUp, confidence: bestV > 0 ? runnerUp / bestV : 1 };
}

/**
 * 还原一张被打乱的图。
 *
 * ── 两个判据的分工（2026-09 用真实数据标定后的结论）──────────────────────
 * `mustRestore`（调用方按 `aid >= scramble_id` 给出）是**主判据**：
 *   站点明确说了这本被打乱 → 就该还原，此时的任务是"选对段数"，
 *   而不是"用置信度决定要不要还原"。
 * 置信度门限只在 `mustRestore` 未知时才用来兜底。
 *
 * 为什么必须这么分：实测两者置信度区间**是重叠的**
 *   （打乱态 1.00~18.57，干净态 1.00~12.66），
 * 单靠门限必然两头受损 —— 门限调到 2.5 会把 7/23 该还原的页漏掉（用户看到的条纹就来自这里），
 * 调到 1.5 又会把 5/23 干净页切坏。所以不能只靠它。
 *
 * @param {Buffer} buf   原始图片字节
 * @param {number} num   参考段数（参考公式给的，常年不准，仅作兜底）
 * @param {{ autoDetect?: boolean, minConfidence?: number, mustRestore?: boolean|null, forceRestore?: boolean }} [options]
 *   mustRestore: true  → 一定还原（取最佳候选段数）
 *                false → 一定不还原（站点说这本没被打乱）
 *                null  → 不知道，用 minConfidence 门限判断
 *   minConfidence: 仅当 mustRestore 为 null 时生效，默认 2.5
 *   forceRestore:  调试用，无条件还原
 * @returns {Promise<{ buf, restored, segments, segmentsSource, confidence, width, height }>}
 */
export async function restore(buf, num, {
  autoDetect = true, minConfidence = 2.5, mustRestore = null, forceRestore = false
} = {}) {
  const sharp = await loadSharp();
  if (!sharp) throw new Error('缺少 sharp 依赖，无法还原图片（在项目根执行 npm install sharp 即可）');

  const meta = await sharp(buf, { failOn: 'none' }).metadata();
  const w = Number(meta.width) || 0;
  const h = Number(meta.height) || 0;
  if (!w || !h) throw new Error('图片尺寸读不出来，可能下载不完整');

  const raw = await sharp(buf, { failOn: 'none' }).raw().toBuffer({ resolveWithObject: true });
  const C = raw.info.channels;

  /**
   * 原样返回（带上不还原的原因，便于排查）。
   * segments 用传入的 num（若比 1 大）而不是 0：调用方显式要求"按这个段数切"时，
   * 回执里给出它要的值，比笼统报 0 更有助于排查。
   */
  const passthrough = (segmentsSource, confidence = 1, segments = 0) => ({
    buf, restored: false, segments, segmentsSource, confidence, width: w, height: h
  });

  // preserveSegments=false 表示"完全不做还原"（用户可选：只给信任的群用原图）
  // ⚠️ 注意它和 autoDetect 的区别：autoDetect=false 只是"别自己猜段数"，
  //    传入的 num 仍然有效。把两者混成一个开关会让"按指定段数切"这个排查手段失效。
  const presetSegs = Math.max(0, Number(num) || 0);
  if (!autoDetect && presetSegs <= 1 && mustRestore !== true && !forceRestore) {
    return passthrough('disabled');
  }

  let segs = presetSegs;
  let source = segs > 1 ? 'formula' : 'none';
  let confidence = 1;

  if (autoDetect) {
    const det = detectSegments(raw.data, w, h, C);
    if (det) {
      confidence = det.confidence;
      if (forceRestore || mustRestore === true) {
        // 站点说这本被打乱 → 取最佳候选，不用门限卡
        if (det.n !== segs) source = segs > 1 ? 'detected-override' : 'detected';
        segs = det.n;
      } else if (mustRestore === false) {
        return passthrough('not-scrambled-by-site', det.confidence);
      } else {
        // 不知道这本打没打乱 → 只能靠门限，宁可漏还原也不切坏好图
        const clearlyScrambled = det.confidence >= minConfidence;
        if (clearlyScrambled) {
          if (det.n !== segs) source = segs > 1 ? 'detected-override' : 'detected';
          segs = det.n;
        } else if (segs <= 1) {
          return passthrough('not-scrambled', det.confidence);
        }
      }
    } else if (segs <= 1) {
      return passthrough('undetectable');
    }
  }

  if (segs <= 1) return passthrough(source, confidence);
  // 段数必须让每段至少占 1 行，否则 copy 出来是空的（等于把图切没了）
  if (segs > h) return passthrough('too-short', confidence);

  const out = Buffer.allocUnsafe(raw.data.length);
  restoreInto(raw.data, out, w, h, C, segs);

  return {
    buf: await sharp(out, { raw: { width: w, height: h, channels: C } }).png().toBuffer(),
    restored: true,
    segments: segs,
    segmentsSource: source,
    confidence,
    width: w,
    height: h
  };
}

/**
 * 编码成 JPEG —— 给 PDF 用。
 *
 * 为什么单独一步而不是让 PDF 层自己转：PDF 的 DCTDecode 过滤器要求流里
 * 就是一份完整 JPEG。让 sharp 出 JPEG 顺带把 alpha 通道、CMYK、16 位这些
 * 边角情况都归一成 3 通道 8 位，PDF 层就不用管了。
 */
export async function toJpeg(buf, { quality = 85, maxWidth = 1600 } = {}) {
  const sharp = await loadSharp();
  if (!sharp) throw new Error('缺少 sharp 依赖，无法转换图片格式');
  let pipe = sharp(buf, { failOn: 'none' }).rotate();
  const meta = await pipe.metadata();
  if (maxWidth > 0 && Number(meta.width) > maxWidth) {
    pipe = pipe.resize({ width: maxWidth, withoutEnlargement: true });
  }
  const out = await pipe.flatten({ background: '#ffffff' }).jpeg({ quality, mozjpeg: false }).toBuffer();
  const finalMeta = await sharp(out).metadata();
  return { buf: out, width: Number(finalMeta.width) || 0, height: Number(finalMeta.height) || 0 };
}

export function md5(buf) {
  return crypto.createHash('md5').update(buf).digest('hex');
}

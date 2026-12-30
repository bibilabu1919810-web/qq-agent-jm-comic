// 双阶段加解密核心与安全文件系统防护模块（v2.2 审计加固版）。
//
// 审计加固项：
// - R-H1：resolveSafeOutputDir 在任何 mkdir 之前定位最近存在祖先，自允许根逐级验证禁止符号链接/目录联接，
//         创建后再次以原始允许根 realpath 复核；assertRegularFileInRoots 先词法验根再 lstat，防存在性探测；
//         safeWriteFileExclusive 支持复核原始 allowedRoots。
// - R-M8：分离明文上限 MAX_PLAIN_FILE_BYTES (240 MiB) 与容器上限 MAX_CONTAINER_BYTES (250 MiB)，
//         保证所有合法写出的受保护文件必能读回；decryptContainer 显式校验真实解密后 data.length <= maxFileBytes。

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { zipEncryptedStore, zipExtract, isAsciiPassword, DEFAULT_ZIP_LIMITS } from './zip.js';

const VAULT_MAGIC = Buffer.from('JMCE', 'ascii');
const VAULT_VERSION = 1;

const PACK_MAGIC = Buffer.from('JMPK', 'ascii');
export const JMPACK_VERSION = 1;
export const JMPACK_FLAGS_PBKDF2_GCM = 0x01;
export const JMPACK_MIN_ITERATIONS = 10_000;
export const JMPACK_MAX_ITERATIONS = 500_000;
export const JMPACK_DEFAULT_ITERATIONS = 150_000;
export const JMPACK_MAX_META_BYTES = 64 * 1024;

// R-M8：统一预算模型：明文单文件 240 MiB，封装容器/磁盘读取上限 250 MiB（留出 10 MiB 给头部/元数据）
export const MAX_PLAIN_FILE_BYTES = 240 * 1024 * 1024;
export const MAX_CONTAINER_BYTES = 250 * 1024 * 1024;
export const JMPACK_MAX_FILE_BYTES = MAX_PLAIN_FILE_BYTES;

const WIN_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;

export function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function generateSafePassword(length = 10) {
  const alphabet = '23456789abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ';
  const bytes = crypto.randomBytes(Math.max(8, length));
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}

// ── 安全路径与逐级防链接逃逸工具（R-H1）──────────────────────────────────

export function sanitizeDisguiseExt(rawExt) {
  const trimmed = String(rawExt ?? '').trim();
  if (!trimmed) return '';
  if (!/^\.?[a-zA-Z0-9]{1,8}$/.test(trimmed)) {
    throw new Error(`非法的伪装扩展名（仅允许 1-8 位字母数字，如 .dat）：${rawExt}`);
  }
  const normalized = trimmed.startsWith('.') ? trimmed : `.${trimmed}`;
  if (WIN_RESERVED_RE.test(normalized.slice(1))) {
    throw new Error(`伪装扩展名不能使用系统保留名：${rawExt}`);
  }
  return normalized.toLowerCase();
}

const GRAPHEME_SEGMENTER = typeof Intl !== 'undefined' && typeof Intl.Segmenter === 'function'
  ? new Intl.Segmenter('en', { granularity: 'grapheme' })
  : null;

/** 将任意字符串规范化为良构 Unicode，彻底消除孤立代理项导致的 URIError/文件名异常（M9）。 */
export function toWellFormedUnicode(raw) {
  const s = String(raw ?? '');
  if (typeof s.toWellFormed === 'function') return s.toWellFormed();
  return s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '\uFFFD');
}

/**
 * 按字素簇（回退 Unicode 码点）同时受字素数、UTF-16 单元数（Windows NTFS 255 上限）
 * 与 UTF-8 字节数（POSIX/ext4 255 上限）三重预算截断，绝不拆断 Emoji 代理对或 ZWJ 组合（M9 / L-02）。
 */
export function sliceUnicodeUnits(text, maxUnits, {
  maxUtf16Units = 160,
  maxUtf8Bytes = 200
} = {}) {
  const wf = toWellFormedUnicode(text);
  const gLimit = Math.max(0, Number(maxUnits) || 0);
  const u16Limit = Math.max(0, Number(maxUtf16Units) || 0);
  const u8Limit = Math.max(0, Number(maxUtf8Bytes) || 0);
  if (gLimit === 0 || u16Limit === 0 || u8Limit === 0) return '';

  const segs = GRAPHEME_SEGMENTER
    ? Array.from(GRAPHEME_SEGMENTER.segment(wf), (s) => s.segment)
    : Array.from(wf);

  let out = '';
  let gCount = 0;
  let u16Count = 0;
  let u8Count = 0;
  for (const seg of segs) {
    const segU16 = seg.length;
    const segU8 = Buffer.byteLength(seg, 'utf8');
    if (gCount + 1 > gLimit || u16Count + segU16 > u16Limit || u8Count + segU8 > u8Limit) {
      break;
    }
    out += seg;
    gCount++;
    u16Count += segU16;
    u8Count += segU8;
  }
  return out;
}

// 为冲突后缀（如 _99_abcd = 8 字符）与路径前缀预留充足余量，确保 Windows(255 UTF-16) / POSIX(255 UTF-8) 均绝不超限
const MAX_SAFE_FILENAME_UTF16 = 200;
const MAX_SAFE_FILENAME_UTF8 = 220;

function extractUsableExt(name, maxLen = 140) {
  const rawExt = path.extname(name);
  const extU16 = rawExt.length;
  const extU8 = Buffer.byteLength(rawExt, 'utf8');
  const extCps = Array.from(rawExt).length;
  const ok = Boolean(rawExt && extCps <= 16 && extU16 <= 24 && extU8 <= 36 && extCps < maxLen);
  return ok ? { ext: rawExt, extCps, extU16, extU8 } : { ext: '', extCps: 0, extU16: 0, extU8: 0 };
}

/** 按扩展名与冲突后缀预留预算后再截断主名，保证产出严格在预算内且对 sanitizeSingleFileName 幂等（L-01）。 */
function buildBudgetedFileName(baseClean, suffix = '', { fallback = 'output.bin', maxLen = 140 } = {}) {
  const { ext, extCps, extU16, extU8 } = extractUsableExt(baseClean, maxLen);
  const suf = toWellFormedUnicode(suffix);
  const sufCps = Array.from(suf).length;
  const sufU16 = suf.length;
  const sufU8 = Buffer.byteLength(suf, 'utf8');

  const stemRaw = ext ? baseClean.slice(0, baseClean.length - ext.length) : baseClean;
  const maxG = Math.max(1, maxLen - extCps - sufCps);
  const maxU16 = Math.max(1, MAX_SAFE_FILENAME_UTF16 - extU16 - sufU16);
  const maxU8 = Math.max(1, MAX_SAFE_FILENAME_UTF8 - extU8 - sufU8);

  let kept = sliceUnicodeUnits(stemRaw, maxG, { maxUtf16Units: maxU16, maxUtf8Bytes: maxU8 })
    .replace(/[. ]+$/g, '')
    .trim();
  if (!kept) kept = 'file';
  let candidate = `${kept}${suf}${ext}`;
  if (!candidate || candidate === '.' || candidate === '..') candidate = fallback;
  if (WIN_RESERVED_RE.test(candidate)) candidate = `_${candidate}`;
  return toWellFormedUnicode(candidate);
}

export function sanitizeSingleFileName(rawName, fallback = 'output.bin', maxLen = 140) {
  const base = path.basename(toWellFormedUnicode(rawName).replace(/\0/g, '').replace(/\\/g, '/'));
  let cleaned = base
    .replace(/[<>:"/\\|?*\x00-\x1f]/g, '_')
    .replace(/[. ]+$/g, '')
    .trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') cleaned = fallback;
  if (WIN_RESERVED_RE.test(cleaned)) cleaned = `_${cleaned}`;

  const needsTrunc = Array.from(cleaned).length > maxLen
    || cleaned.length > MAX_SAFE_FILENAME_UTF16
    || Buffer.byteLength(cleaned, 'utf8') > MAX_SAFE_FILENAME_UTF8;

  if (needsTrunc) {
    cleaned = buildBudgetedFileName(cleaned, '', { fallback, maxLen });
  }
  if (!cleaned || cleaned === '.' || cleaned === '..') cleaned = fallback;
  if (WIN_RESERVED_RE.test(cleaned)) cleaned = `_${cleaned}`;
  return toWellFormedUnicode(cleaned);
}

/**
 * 为批量解包/保存统一分配预算内唯一文件名（L-01）：
 * 先为扩展名与 `_2`/`_3` 编号预留 UTF-16 与 UTF-8 空间再截断主名，并以最终落盘名去重，
 * 确保传给 safeWriteFileExclusive 时绝不会把编号裁掉。
 */
export function allocateUniqueFileName(rawName, usedLowerSet, fallback = 'output.bin', maxLen = 140) {
  const base = sanitizeSingleFileName(rawName, fallback, maxLen);
  if (!usedLowerSet.has(base.toLowerCase())) {
    usedLowerSet.add(base.toLowerCase());
    return base;
  }
  for (let seq = 2; seq < 10000; seq++) {
    const candidate = buildBudgetedFileName(base, `_${seq}`, { fallback, maxLen });
    const key = candidate.toLowerCase();
    if (!usedLowerSet.has(key)) {
      usedLowerSet.add(key);
      return candidate;
    }
  }
  throw new Error(`无法为批量输出分配唯一文件名：${base}`);
}

export function isWindowsUncOrDevicePath(p) {
  const s = String(p ?? '').trim();
  return /^\\\\|^\/\/|^[a-zA-Z]:\\\\\?\\|^\\\\[.?]\\/.test(s);
}

function isSameOrInside(parentPath, childPath) {
  const rel = path.relative(parentPath, childPath);
  if (rel === '') return true;
  return !rel.startsWith('..') && !path.isAbsolute(rel);
}

function isStrictlyInside(parentPath, childPath) {
  const rel = path.relative(parentPath, childPath);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/**
 * 在可信允许根列表中匹配包含 targetAbs 的根，并从根向下逐段检查中间段（绝不允许经过任何符号链接/目录联接）。
 * 支持通过 _fs 注入模拟文件系统以供离线单测直接验证 R-H1。
 */
function resolveTrustedRootAndVerifyAncestors(targetAbs, allowedRoots, { allowEqualRoot = true, _fs = fs } = {}) {
  const realRoots = [];
  for (const r of allowedRoots) {
    const absR = path.resolve(String(r));
    if (!_fs.existsSync(absR)) continue;
    const stR = _fs.lstatSync(absR);
    if (stR.isSymbolicLink() || !stR.isDirectory()) continue;
    const realR = _fs.realpathSync(absR);
    realRoots.push({ absR, realR });
  }
  if (!realRoots.length) {
    throw new Error('没有可用的合法允许根目录');
  }

  // ① 先做词法范围筛选（既支持 realR 也支持原始 absR），越界立即拒绝，绝不碰外部文件系统
  let matched = null;
  for (const entry of realRoots) {
    const okLex = allowEqualRoot
      ? (isSameOrInside(entry.realR, targetAbs) || isSameOrInside(entry.absR, targetAbs))
      : (isStrictlyInside(entry.realR, targetAbs) || isStrictlyInside(entry.absR, targetAbs));
    if (okLex) {
      matched = entry;
      break;
    }
  }
  if (!matched) {
    throw new Error('拒绝访问或写入允许根目录之外的路径');
  }

  // 归一化起始根：若目标是以 absR 为前缀则换算到 realR 下相对路径
  const baseForRel = isSameOrInside(matched.realR, targetAbs) ? matched.realR : matched.absR;
  const relStr = path.relative(baseForRel, targetAbs);
  const segments = relStr ? relStr.split(path.sep).filter(Boolean) : [];

  // ② 从可信根逐级向下检查每一个已存在的目录段：拒绝任何符号链接 / Windows 目录联接（Junction），
  //    并对每一个已存在祖先核验 realpath 仍严格在 matched.realR 内（R-H1 核心防线）
  let cursor = matched.realR;
  let existingPrefix = matched.realR;
  const missingSegments = [];

  for (let i = 0; i < segments.length; i++) {
    const next = path.join(cursor, segments[i]);
    if (missingSegments.length > 0) {
      missingSegments.push(segments[i]);
      cursor = next;
      continue;
    }
    if (!_fs.existsSync(next)) {
      missingSegments.push(segments[i]);
      cursor = next;
      continue;
    }
    const lst = _fs.lstatSync(next);
    if (lst.isSymbolicLink()) {
      throw new Error(`拒绝穿越符号链接或目录联接：${segments[i]}`);
    }
    // 对已存在中间段检查 realpath 是否仍被约束在 matched.realR 内（拦截 Junction / 重定向挂载点）
    const realNext = _fs.realpathSync(next);
    if (!isSameOrInside(matched.realR, realNext)) {
      throw new Error(`检测到目录重定向越界（跳出允许根目录）：${segments[i]}`);
    }
    // 除最后一段外，已存在的中间祖先必须是目录
    if (i < segments.length - 1 && !lst.isDirectory()) {
      throw new Error(`路径中间段不是目录：${segments[i]}`);
    }
    existingPrefix = realNext;
    cursor = next;
  }

  return {
    realRoot: matched.realR,
    existingPrefix,
    missingSegments,
    resolvedTarget: cursor
  };
}

/**
 * 校验输入文件位于允许根内、非符号链接、为普通文件且体积在上限内（R-H1 修复先验根防存在性探测）。
 */
export function assertRegularFileInRoots(inputPath, {
  allowedRoots = null,
  maxBytes = MAX_CONTAINER_BYTES,
  _fs = fs
} = {}) {
  const raw = String(inputPath ?? '').trim();
  if (!raw) throw new Error('文件路径不能为空');
  if (isWindowsUncOrDevicePath(raw)) {
    throw new Error('拒绝访问网络共享（UNC）或设备路径');
  }
  const abs = path.resolve(raw);

  // R-H1：有 allowedRoots 时先做词法筛选 + 逐级防链接验根，越界直接统一拒绝，不先 lstat 泄露宿主机文件存在性
  let realRoot = null;
  if (Array.isArray(allowedRoots) && allowedRoots.length > 0) {
    const verified = resolveTrustedRootAndVerifyAncestors(abs, allowedRoots, { allowEqualRoot: false, _fs });
    realRoot = verified.realRoot;
    if (verified.missingSegments.length > 0) {
      throw new Error(`文件不存在或不可访问：${path.basename(abs)}`);
    }
  }

  let lst;
  try {
    lst = _fs.lstatSync(abs);
  } catch {
    throw new Error(`文件不存在或不可访问：${path.basename(abs)}`);
  }
  if (lst.isSymbolicLink()) {
    throw new Error('拒绝读取符号链接文件');
  }
  if (!lst.isFile()) {
    throw new Error('目标不是普通文件');
  }
  if (lst.size <= 0) {
    throw new Error('目标文件为空');
  }
  if (lst.size > maxBytes) {
    throw new Error(`文件体积（${lst.size}B）超过安全上限（${maxBytes}B）`);
  }

  const realFile = _fs.realpathSync(abs);
  if (realRoot && !isStrictlyInside(realRoot, realFile)) {
    throw new Error('拒绝访问允许目录之外的文件');
  }
  return { absPath: realFile, size: lst.size };
}

/**
 * 校验并创建安全输出目录（R-H1 核心修复）：
 * - 有 allowedRoots 时，先从允许根逐级验证所有已存在祖先（拒绝符号链接/Windows 目录联接逃逸），
 *   确认无越界后才逐级建目录，建完再用原始 realRoot 复核最终 realpath！
 */
export function resolveSafeOutputDir(targetDir, { allowedRoots = null, _fs = fs } = {}) {
  const raw = String(targetDir ?? '').trim();
  if (!raw) throw new Error('输出目录不能为空');
  if (isWindowsUncOrDevicePath(raw)) {
    throw new Error('拒绝写入网络共享（UNC）或设备路径');
  }
  const abs = path.resolve(raw);

  if (Array.isArray(allowedRoots) && allowedRoots.length > 0) {
    const { realRoot, existingPrefix, missingSegments } = resolveTrustedRootAndVerifyAncestors(
      abs,
      allowedRoots,
      { allowEqualRoot: true, _fs }
    );
    // 已存在的末级目标也必须校验是目录而非文件
    if (missingSegments.length === 0) {
      const st = _fs.lstatSync(existingPrefix);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error('目标输出路径必须是真实目录而非符号链接或文件');
      }
      return existingPrefix;
    }

    // 仅在祖先全部验证安全后，才逐级创建缺失目录并复核真实路径
    let cur = existingPrefix;
    for (const seg of missingSegments) {
      if (seg === '.' || seg === '..' || WIN_RESERVED_RE.test(seg)) {
        throw new Error(`非法目录段名：${seg}`);
      }
      cur = path.join(cur, seg);
      if (!_fs.existsSync(cur)) {
        _fs.mkdirSync(cur);
      } else {
        const st = _fs.lstatSync(cur);
        if (st.isSymbolicLink() || !st.isDirectory()) {
          throw new Error(`路径段不是安全目录：${seg}`);
        }
      }
      const realCur = _fs.realpathSync(cur);
      if (!isSameOrInside(realRoot, realCur)) {
        throw new Error('新建目录最终真实路径越出允许根目录，已中止');
      }
      cur = realCur;
    }
    return cur;
  }

  // 无 allowedRoots 限制（仅限本地 CLI 显式指定目录）：仍校验若已存在不能是符号链接或普通文件
  if (_fs.existsSync(abs)) {
    const st = _fs.lstatSync(abs);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error('目标输出路径必须是真实目录而非符号链接或文件');
    }
  } else {
    _fs.mkdirSync(abs, { recursive: true });
  }
  return _fs.realpathSync(abs);
}

const RETRYABLE_UNLINK_CODES = new Set(['EBUSY', 'EPERM', 'EACCES', 'EMFILE', 'ENFILE']);
const SLEEP_SAB = typeof SharedArrayBuffer === 'function' ? new Int32Array(new SharedArrayBuffer(4)) : null;
export const MAX_AUTO_CLEANUP_VERIFY_BYTES = MAX_CONTAINER_BYTES; // 250 MiB，与容器上限一致并采用 1 MiB 分块校验（L-02）
export const DEFAULT_AUTO_SWEEP_BYTES = 32 * 1024 * 1024; // 自动清扫单轮字节预算（防止持续占用反复全量同步读取）
const PENDING_CLEANUP_BASE_BACKOFF_MS = 2_000;
const PENDING_CLEANUP_MAX_BACKOFF_MS = 60_000;
const HASH_CHUNK_BYTES = 1024 * 1024;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

/** 仅对外暴露受控标准错误码，杜绝自定义异常 message 意外带出宿主机绝对路径。 */
function formatSafeErrorCode(err) {
  const code = typeof err?.code === 'string' ? err.code.trim() : '';
  if (/^[A-Z0-9_]{2,32}$/.test(code)) return code;
  return 'CLEANUP_ERROR';
}

function syncPauseMs(ms) {
  if (ms <= 0 || !SLEEP_SAB) return;
  try { Atomics.wait(SLEEP_SAB, 0, 0, ms); } catch { /* ignore */ }
}

function normalizeFileIdentity(st) {
  if (!st || typeof st !== 'object') return null;
  if (st.dev === undefined || st.dev === null || st.ino === undefined || st.ino === null) return null;
  if (st.size === undefined || st.size === null) return null;
  let dev;
  let ino;
  let size;
  try {
    dev = typeof st.dev === 'bigint' ? st.dev : BigInt(Math.trunc(Number(st.dev)));
    ino = typeof st.ino === 'bigint' ? st.ino : BigInt(Math.trunc(Number(st.ino)));
    size = Number(st.size);
  } catch {
    return null;
  }
  // H-01：必须存在非零文件索引号（ino > 0n）与合法非负安全整数长度，才能唯一标识文件身份
  if (ino <= 0n || !Number.isSafeInteger(size) || size < 0) return null;
  return { dev, ino, size };
}

function readStatIdentity(statFn, arg) {
  if (typeof statFn !== 'function') return null;
  try {
    const st = statFn(arg, { bigint: true });
    const id = normalizeFileIdentity(st);
    if (id) return { ...id, raw: st };
  } catch { /* 兼容不接受 options 的模拟 stat */ }
  try {
    const st = statFn(arg);
    const id = normalizeFileIdentity(st);
    if (id) return { ...id, raw: st };
  } catch { /* ignore */ }
  return null;
}

/** 从 number 或 BigInt stat.size 安全提取字节数（修复 M-01：绝不因 BigInt 跳过短写检查）。 */
function extractStatSize(st) {
  if (!st || typeof st !== 'object') return null;
  if (typeof st.size === 'number' && Number.isSafeInteger(st.size) && st.size >= 0) return st.size;
  if (typeof st.size === 'bigint' && st.size >= 0n && st.size <= BigInt(Number.MAX_SAFE_INTEGER)) {
    return Number(st.size);
  }
  return null;
}

function hasCompleteVerifiedIdentity(rec, maxVerifyBytes = MAX_AUTO_CLEANUP_VERIFY_BYTES) {
  return Boolean(
    rec
    && typeof rec.filePath === 'string' && rec.filePath
    && typeof rec.parentRealDir === 'string' && rec.parentRealDir
    && typeof rec.dev === 'bigint'
    && typeof rec.ino === 'bigint' && rec.ino > 0n
    && Number.isSafeInteger(rec.size) && rec.size >= 0 && rec.size <= maxVerifyBytes
    && typeof rec.sha256 === 'string' && SHA256_HEX_RE.test(rec.sha256)
  );
}

function statIdentityWithError(statFn, arg) {
  if (typeof statFn !== 'function') {
    return { status: 'unverifiable', id: null, error: new Error('文件系统缺少 stat 接口') };
  }
  let lastErr = null;
  try {
    const st = statFn(arg, { bigint: true });
    const id = normalizeFileIdentity(st);
    if (id) return { status: 'ok', id: { ...id, raw: st }, error: null };
    return { status: 'invalid', id: null, raw: st, error: null };
  } catch (e) {
    if (e?.code === 'ENOENT') return { status: 'gone', id: null, error: e };
    if (RETRYABLE_UNLINK_CODES.has(e?.code)) return { status: 'transient', id: null, error: e };
    lastErr = e;
  }
  try {
    const st = statFn(arg);
    const id = normalizeFileIdentity(st);
    if (id) return { status: 'ok', id: { ...id, raw: st }, error: null };
    return { status: 'invalid', id: null, raw: st, error: null };
  } catch (e) {
    if (e?.code === 'ENOENT') return { status: 'gone', id: null, error: e };
    if (RETRYABLE_UNLINK_CODES.has(e?.code)) return { status: 'transient', id: null, error: e };
    return { status: 'unverifiable', id: null, error: e || lastErr };
  }
}

/**
 * 有界分块计算文件 SHA-256（L-02）：
 * - 优先以 1 MiB 块通过 openSync('r') + fstatSync + readSync 流式校验，峰值内存恒定 <= 1 MiB，支持高达 250 MiB 文件；
 * - 仅在真实 fs 或同时实现自定义 openSync/readSync 的虚拟文件系统上启用分块句柄读取，避免自定义虚拟 fd 误传给原生 fs.readSync；
 * - 若不支持句柄分块读取则回退至 readFileSync（受同一 maxVerifyBytes 约束）；
 * - 明确区分 gone / mismatch / transient(EBUSY 等占用) / unverifiable，避免把暂时占用误判为文件已替换。
 */
function hashFileChunkedSync(_fs, filePath, expectedId, maxVerifyBytes = MAX_AUTO_CLEANUP_VERIFY_BYTES) {
  if (!expectedId || expectedId.size < 0 || expectedId.size > maxVerifyBytes) {
    return { status: 'unverifiable', hash: null, reason: '超出核验长度预算' };
  }

  const canUseChunkedRead = typeof _fs.openSync === 'function'
    && typeof _fs.readSync === 'function'
    && typeof _fs.closeSync === 'function'
    && (_fs.openSync === fs.openSync || _fs.readSync !== fs.readSync);

  if (canUseChunkedRead) {
    let rfd = null;
    try {
      rfd = _fs.openSync(filePath, 'r');
      if (typeof _fs.fstatSync === 'function') {
        const rStatRes = statIdentityWithError(_fs.fstatSync, rfd);
        if (rStatRes.status === 'gone') return { status: 'gone', hash: null };
        if (rStatRes.status === 'transient') return { status: 'transient', hash: null, error: rStatRes.error };
        if (rStatRes.status !== 'ok') return { status: 'unverifiable', hash: null, error: rStatRes.error };
        const rStat = rStatRes.id;
        if (rStat.dev !== expectedId.dev || rStat.ino !== expectedId.ino || rStat.size !== expectedId.size) {
          return { status: 'mismatch', hash: null, reason: '打开句柄后文件身份已变更' };
        }
      }
      const hash = crypto.createHash('sha256');
      const chunkBuf = Buffer.allocUnsafe(Math.min(HASH_CHUNK_BYTES, Math.max(1, expectedId.size)));
      let total = 0;
      while (total < expectedId.size) {
        const want = Math.min(chunkBuf.length, expectedId.size - total);
        const n = _fs.readSync(rfd, chunkBuf, 0, want, total);
        if (n <= 0) break;
        hash.update(n === chunkBuf.length ? chunkBuf : chunkBuf.subarray(0, n));
        total += n;
      }
      const extra = Buffer.allocUnsafe(1);
      const more = _fs.readSync(rfd, extra, 0, 1, total);
      if (total !== expectedId.size || more > 0) {
        return { status: 'mismatch', hash: null, reason: '文件内容长度与预期不符' };
      }
      return { status: 'ok', hash: hash.digest('hex') };
    } catch (e) {
      if (e?.code === 'ENOENT') return { status: 'gone', hash: null };
      if (RETRYABLE_UNLINK_CODES.has(e?.code)) return { status: 'transient', hash: null, error: e };
      if (!(e?.code === 'EBADF' || e?.code === 'EINVAL' || e?.code === 'ENOSYS' || e instanceof TypeError)) {
        return { status: 'unverifiable', hash: null, error: e };
      }
    } finally {
      if (rfd !== null) {
        try { _fs.closeSync(rfd); } catch { /* ignore */ }
      }
    }
  }

  if (typeof _fs.readFileSync === 'function') {
    try {
      const content = _fs.readFileSync(filePath);
      if (!Buffer.isBuffer(content) || content.length !== expectedId.size) {
        return { status: 'mismatch', hash: null, reason: '文件内容长度与预期不符' };
      }
      return { status: 'ok', hash: sha256Hex(content) };
    } catch (e) {
      if (e?.code === 'ENOENT') return { status: 'gone', hash: null };
      if (RETRYABLE_UNLINK_CODES.has(e?.code)) return { status: 'transient', hash: null, error: e };
      return { status: 'unverifiable', hash: null, error: e };
    }
  }
  return { status: 'unverifiable', hash: null, reason: '文件系统缺少读取接口' };
}

/**
 * 在每次执行 unlink 前独立完成完整 5 重强身份校验（H-01 / L-02）：
 * 1. 记录具备完整且不超预算的 parentRealDir + dev + ino(>0) + size + sha256；
 * 2. 父目录 realpath 严格等于 parentRealDir 且目标位于其直接子层；
 * 3. 读前 lstat 确认非符号链接普通文件且 dev/ino/size 全等；
 * 4. 1 MiB 分块校验实际字节数与 SHA-256 与登记摘要全等；
 * 5. 读后二次 lstat 确认 dev/ino/size 未发生变化。
 */
function verifyFileIdentityOnDisk(_fs, expected, { maxVerifyBytes = MAX_AUTO_CLEANUP_VERIFY_BYTES } = {}) {
  const effectiveCap = Math.min(maxVerifyBytes, expected?.maxVerifyBytes ?? MAX_AUTO_CLEANUP_VERIFY_BYTES);
  if (!hasCompleteVerifiedIdentity(expected, effectiveCap)) {
    return { ok: false, gone: false, replaced: false, transient: false, unverifiable: true, reason: '缺少可信文件身份或超出核验预算' };
  }
  try {
    if (typeof _fs.existsSync === 'function' && !_fs.existsSync(expected.filePath)) {
      return { ok: false, gone: true, replaced: false, transient: false, unverifiable: false, reason: '目标已不存在' };
    }
    if (typeof _fs.realpathSync !== 'function') {
      return { ok: false, gone: false, replaced: false, transient: false, unverifiable: true, reason: '文件系统缺少 realpathSync' };
    }
    const curParentReal = _fs.realpathSync(path.dirname(expected.filePath));
    if (curParentReal !== expected.parentRealDir) {
      return { ok: false, gone: false, replaced: true, transient: false, unverifiable: false, reason: '父目录真实路径已变化' };
    }
    const expectedPath = path.join(curParentReal, path.basename(expected.filePath));
    if (!isStrictlyInside(curParentReal, expectedPath)) {
      return { ok: false, gone: false, replaced: true, transient: false, unverifiable: false, reason: '目标路径越出预期父目录' };
    }

    const preRes = statIdentityWithError(_fs.lstatSync, expected.filePath);
    if (preRes.status === 'gone') {
      return { ok: false, gone: true, replaced: false, transient: false, unverifiable: false, reason: '目标已不存在' };
    }
    if (preRes.status === 'transient') {
      return { ok: false, gone: false, replaced: false, transient: true, unverifiable: false, reason: '读取文件状态暂时受阻', error: preRes.error };
    }
    if (preRes.status === 'unverifiable') {
      return { ok: false, gone: false, replaced: false, transient: false, unverifiable: true, reason: '无法读取文件状态', error: preRes.error };
    }
    const pre = preRes.id;
    if (!pre || !pre.raw || pre.raw.isSymbolicLink() || !pre.raw.isFile()) {
      return { ok: false, gone: false, replaced: true, transient: false, unverifiable: false, reason: '目标已非普通文件或变为符号链接' };
    }
    if (pre.dev !== expected.dev || pre.ino !== expected.ino || pre.size !== expected.size) {
      return { ok: false, gone: false, replaced: true, transient: false, unverifiable: false, reason: '文件身份（dev/ino/size）已变更' };
    }

    const hashRes = hashFileChunkedSync(_fs, expected.filePath, expected, effectiveCap);
    if (hashRes.status === 'gone') {
      return { ok: false, gone: true, replaced: false, transient: false, unverifiable: false, reason: '目标已不存在' };
    }
    if (hashRes.status === 'transient') {
      return { ok: false, gone: false, replaced: false, transient: true, unverifiable: false, reason: '校验内容时文件暂时被占用', error: hashRes.error };
    }
    if (hashRes.status === 'unverifiable') {
      return { ok: false, gone: false, replaced: false, transient: false, unverifiable: true, reason: hashRes.reason || '无法读取文件内容', error: hashRes.error };
    }
    if (hashRes.status !== 'ok' || hashRes.hash !== expected.sha256) {
      return { ok: false, gone: false, replaced: true, transient: false, unverifiable: false, reason: '文件内容摘要不匹配' };
    }

    const postRes = statIdentityWithError(_fs.lstatSync, expected.filePath);
    if (postRes.status === 'gone') {
      return { ok: false, gone: true, replaced: false, transient: false, unverifiable: false, reason: '目标已不存在' };
    }
    if (postRes.status === 'transient') {
      return { ok: false, gone: false, replaced: false, transient: true, unverifiable: false, reason: '二次校验文件状态暂时受阻', error: postRes.error };
    }
    if (postRes.status === 'unverifiable') {
      return { ok: false, gone: false, replaced: false, transient: false, unverifiable: true, reason: '无法完成二次状态校验', error: postRes.error };
    }
    const post = postRes.id;
    if (!post || !post.raw || post.raw.isSymbolicLink() || !post.raw.isFile()
      || post.dev !== expected.dev || post.ino !== expected.ino || post.size !== expected.size) {
      return { ok: false, gone: false, replaced: true, transient: false, unverifiable: false, reason: '校验期间文件身份发生变更' };
    }
    return { ok: true, gone: false, replaced: false, transient: false, unverifiable: false, reason: '' };
  } catch (e) {
    if (e?.code === 'ENOENT') {
      return { ok: false, gone: true, replaced: false, transient: false, unverifiable: false, reason: '目标已不存在' };
    }
    if (RETRYABLE_UNLINK_CODES.has(e?.code)) {
      return { ok: false, gone: false, replaced: false, transient: true, unverifiable: false, reason: '身份核验暂时受阻', error: e };
    }
    return { ok: false, gone: false, replaced: false, transient: false, unverifiable: true, reason: e?.message || '身份核验异常', error: e };
  }
}

/**
 * 每次删除尝试前都重新执行完整身份与父目录校验（H-01）：
 * 若首次删除遇到 EBUSY 且重试期间文件被替换，下一次尝试前会立即识别并停止，绝不发起第二次 unlinkSync！
 */
function verifyAndRemoveWithRetry(_fs, expected, {
  maxRetries = 3,
  retryDelayMs = 6,
  maxVerifyBytes = MAX_AUTO_CLEANUP_VERIFY_BYTES
} = {}) {
  let lastErr = null;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const check = verifyFileIdentityOnDisk(_fs, expected, { maxVerifyBytes });
    if (check.gone) return { removed: true, replaced: false, unverifiable: false, error: null };
    if (!check.ok) {
      if (check.transient) {
        lastErr = check.error || new Error(check.reason);
        if (attempt === maxRetries) break;
        syncPauseMs(retryDelayMs * (attempt + 1));
        continue;
      }
      return {
        removed: false,
        replaced: check.replaced,
        unverifiable: check.unverifiable,
        error: check.error || new Error(check.reason)
      };
    }
    try {
      if (typeof _fs.unlinkSync === 'function') _fs.unlinkSync(expected.filePath);
      else if (typeof _fs.rmSync === 'function') _fs.rmSync(expected.filePath, { force: true });
      else return { removed: false, replaced: false, unverifiable: true, error: new Error('文件系统缺少 unlinkSync/rmSync 接口') };
      return { removed: true, replaced: false, unverifiable: false, error: null };
    } catch (e) {
      if (e?.code === 'ENOENT') return { removed: true, replaced: false, unverifiable: false, error: null };
      lastErr = e;
      if (!RETRYABLE_UNLINK_CODES.has(e?.code) || attempt === maxRetries) break;
      syncPauseMs(retryDelayMs * (attempt + 1));
    }
  }
  return { removed: false, replaced: false, unverifiable: false, error: lastErr };
}

/**
 * 待补偿清理的残件登记表（H-01 / L-02 / L-03）：
 * 登记与清扫共享完全一致的身份与容量上限策略（maxVerifyBytes），任一不满足均拒绝入队并显式告警。
 */
export const pendingCleanupArtifacts = [];

function recordPendingCleanup({
  filePath,
  parentRealDir,
  dev,
  ino,
  size,
  sha256,
  kind = 'temp',
  maxVerifyBytes = MAX_AUTO_CLEANUP_VERIFY_BYTES
}) {
  const entry = {
    filePath,
    parentRealDir,
    dev,
    ino,
    size,
    sha256: typeof sha256 === 'string' ? sha256.toLowerCase() : null,
    kind,
    maxVerifyBytes,
    attempts: 0,
    lastAttemptAt: 0,
    nextAttemptAt: 0,
    createdAt: Date.now()
  };
  if (!hasCompleteVerifiedIdentity(entry, maxVerifyBytes)) return false;
  if (pendingCleanupArtifacts.some((x) => x.filePath === filePath && x.dev === dev && x.ino === ino)) return true;
  pendingCleanupArtifacts.push(entry);
  if (pendingCleanupArtifacts.length > 256) pendingCleanupArtifacts.shift();
  return true;
}

/**
 * 对已登记残件执行单次强身份核验补偿清理（H-01 / L-02 / Low-02 / 性能节流）：
 * - 先执行目录过滤，再按记录自身登记预算验证身份，绝不因其他目录或单次降低 maxVerifyBytes 而静默丢弃合法记录；
 * - 若本轮调用 maxVerifyBytes 小于某记录体积，仅跳过并保留该记录，绝不跳过校验删除；
 * - 每次清扫仅做 1 次「完整身份重验 → 删除」（maxRetries: 0）；遇到 EBUSY 占用保留记录并更新指数退避时间，
 *   配合 respectBackoff + maxSweepBytes 防止热路径反复同步读取同一持续占用文件，同时每次重试前仍完整重验身份；
 * - 若文件已不存在或身份已变更（replaced），立即移出队列且绝不调用删除。
 */
export function sweepPendingArtifacts(_fs = fs, {
  dirFilter = null,
  maxVerifyBytes = MAX_AUTO_CLEANUP_VERIFY_BYTES,
  respectBackoff = false,
  maxSweepBytes = Infinity,
  now = Date.now()
} = {}) {
  let cleaned = 0;
  let sweptBytes = 0;
  for (let i = pendingCleanupArtifacts.length - 1; i >= 0; i--) {
    const rec = pendingCleanupArtifacts[i];
    if (dirFilter && rec.parentRealDir !== dirFilter && path.dirname(rec.filePath) !== dirFilter) continue;

    const recCap = Math.min(MAX_AUTO_CLEANUP_VERIFY_BYTES, rec.maxVerifyBytes ?? MAX_AUTO_CLEANUP_VERIFY_BYTES);
    if (!hasCompleteVerifiedIdentity(rec, recCap)) {
      pendingCleanupArtifacts.splice(i, 1);
      continue;
    }
    if (rec.size > maxVerifyBytes) continue;
    if (respectBackoff && rec.nextAttemptAt && now < rec.nextAttemptAt) continue;
    if (Number.isFinite(maxSweepBytes) && sweptBytes > 0 && (sweptBytes + rec.size) > maxSweepBytes) continue;

    sweptBytes += rec.size;
    const rem = verifyAndRemoveWithRetry(_fs, rec, { maxRetries: 0, maxVerifyBytes: recCap });
    if (rem.removed) {
      pendingCleanupArtifacts.splice(i, 1);
      cleaned++;
    } else if (rem.replaced) {
      // 文件已被替换，永久放弃清理并移除登记
      pendingCleanupArtifacts.splice(i, 1);
    } else {
      // 遇 EBUSY/暂时不可读：保留在队列并按次数指数退避；
      // 大文件（>= 1 MiB）首次遇阻即退避以防热路径重复全量同步读取，
      // 小文件（< 1 MiB）允许相邻两次跨目录尝试后再进入退避，兼顾背靠背小残件即时补偿与持续占用节流
      rec.attempts = (rec.attempts || 0) + 1;
      rec.lastAttemptAt = now;
      const backoffStartAttempt = rec.size >= HASH_CHUNK_BYTES ? 1 : 2;
      if (rec.attempts >= backoffStartAttempt) {
        const exp = Math.min(rec.attempts - backoffStartAttempt, 5);
        const backoffMs = Math.min(
          PENDING_CLEANUP_MAX_BACKOFF_MS,
          PENDING_CLEANUP_BASE_BACKOFF_MS * (2 ** exp)
        );
        rec.nextAttemptAt = now + backoffMs;
      }
    }
  }
  return cleaned;
}

function captureVerifiedPartialSha256(_fs, filePath, fdId, maxVerifyBytes = MAX_AUTO_CLEANUP_VERIFY_BYTES) {
  if (!fdId || fdId.size > maxVerifyBytes) return null;
  const pre = readStatIdentity(_fs.lstatSync, filePath);
  if (!pre || !pre.raw || pre.raw.isSymbolicLink() || !pre.raw.isFile()) return null;
  if (pre.dev !== fdId.dev || pre.ino !== fdId.ino || pre.size !== fdId.size) return null;
  const hashRes = hashFileChunkedSync(_fs, filePath, fdId, maxVerifyBytes);
  if (hashRes.status !== 'ok' || !hashRes.hash) return null;
  const post = readStatIdentity(_fs.lstatSync, filePath);
  if (!post || !post.raw || post.raw.isSymbolicLink() || !post.raw.isFile()) return null;
  if (post.dev !== fdId.dev || post.ino !== fdId.ino || post.size !== fdId.size) return null;
  return hashRes.hash;
}

function writeAndVerifyExclusive(_fs, filePath, data, parentRealDir, {
  maxVerifyBytes = MAX_AUTO_CLEANUP_VERIFY_BYTES
} = {}) {
  // 打开文件前即拒绝缺少必要安全写入/长度核验能力的非标准文件系统适配器
  if (!_fs
    || typeof _fs.openSync !== 'function'
    || typeof _fs.writeFileSync !== 'function'
    || typeof _fs.fstatSync !== 'function'
    || typeof _fs.closeSync !== 'function') {
    throw new Error('文件系统适配器缺少安全写入与长度核验所需的必要接口（openSync/writeFileSync/fstatSync/closeSync）');
  }
  let fd = null;
  let created = false;
  let completed = false;
  let capturedFdId = null;
  try {
    fd = _fs.openSync(filePath, 'wx', 0o600);
    created = true;
    capturedFdId = readStatIdentity(_fs.fstatSync, fd);
    _fs.writeFileSync(fd, data);
    // M-01：强制比较规范化后的 postWrite.size，并同时兼容 BigInt / number stat.size；长度不符或无法核验立即失败
    const postWrite = readStatIdentity(_fs.fstatSync, fd);
    if (postWrite) capturedFdId = postWrite;
    let actualSize = postWrite ? postWrite.size : null;
    if (actualSize === null) {
      let rawSt = null;
      try { rawSt = _fs.fstatSync(fd); } catch { rawSt = null; }
      actualSize = extractStatSize(rawSt);
    }
    if (actualSize === null || actualSize !== data.length) {
      const err = new Error(
        `写入长度不完整或无法核验（期望 ${data.length}B，实际 ${actualSize === null ? '未知' : `${actualSize}B`}）`
      );
      err.code = 'ENOSPC';
      throw err;
    }
    const toClose = fd;
    fd = null;
    _fs.closeSync(toClose);
    completed = true;
    return capturedFdId;
  } catch (e) {
    if (fd !== null) {
      // 关闭 fd 之前尽量从打开中的文件句柄读取最终 dev/ino/size（H-01）
      const latestId = readStatIdentity(_fs.fstatSync, fd);
      if (latestId) capturedFdId = latestId;
      try { _fs.closeSync(fd); } catch { /* ignore */ }
    }
    // H1 + H-01 + L-02 + L-03：仅在取得完整可验证身份后才执行「每次重验再删除」；否则停止自动删除并显式报告
    if (created && !completed) {
      const actualSha = captureVerifiedPartialSha256(_fs, filePath, capturedFdId, maxVerifyBytes);
      const partialIdentity = (capturedFdId && actualSha)
        ? {
            filePath,
            parentRealDir,
            dev: capturedFdId.dev,
            ino: capturedFdId.ino,
            size: capturedFdId.size,
            sha256: actualSha,
            kind: 'partial-write',
            maxVerifyBytes
          }
        : null;

      if (!partialIdentity) {
        const overCap = Boolean(capturedFdId && capturedFdId.size > maxVerifyBytes);
        if (e && typeof e === 'object') {
          e.cleanupError = new Error(overCap ? '残件体积超过自动核验上限' : '无法确认残件文件身份');
          e.leftoverPath = filePath;
          e.cleanupRegistered = false;
          e.cleanupUnverified = true;
          e.message = `${e.message}（${overCap ? '残件超过自动校验上限' : '无法确认残件身份'}，已停止自动删除，请人工核查）`;
        }
      } else {
        const rem = verifyAndRemoveWithRetry(_fs, partialIdentity, { maxRetries: 3, retryDelayMs: 6, maxVerifyBytes });
        if (!rem.removed) {
          const registered = Boolean(!rem.replaced && !rem.unverifiable && recordPendingCleanup(partialIdentity));
          if (e && typeof e === 'object') {
            e.cleanupError = rem.error;
            e.leftoverPath = filePath;
            e.cleanupRegistered = registered;
            e.cleanupUnverified = !registered;
            const statusNote = rem.replaced
              ? '清理重试期间目标已变更，已立即停止删除'
              : (registered ? '已验证文件身份并登记待补偿清理' : '无法确认残件身份，已停止自动补偿删除，请人工核查');
            e.message = `${e.message}（且残件清理失败：${formatSafeErrorCode(rem.error)}，${statusNote}）`;
          }
        }
      }
    }
    throw e;
  }
}

/**
 * 安全独占写入单个文件到指定目录（R-H1 + H1 + H-01 + M-01 + L-01 + L-02 + L-03 加固）：
 * - 先通过 allowedRoots 校验真实边界，并触发跨目录已验证残件补偿清理；
 * - 路径 A（默认）：同目录独占临时文件完整写盘、核对 BigInt/number 字节长度、采集打开 fd 身份、关闭并经 linkSync 原子发布；
 *   临时文件删除每次重试前均重验身份；无论硬链接成功或回退直写，未完成的临时清理告警均完整向上透传（不含宿主机绝对路径）；
 * - 路径 B（不支持硬链接时的回退）：直接对最终目标执行 wx 独占写入（注意：非硬链接文件系统上写入期间短暂可见，
 *   但仍防覆盖；写/校验/关失败时仅在身份完整确认后执行重验删除，失败保留复合异常）。
 */
export function safeWriteFileExclusive(dir, rawFileName, data, {
  collisionPolicy = 'unique',
  allowedRoots = null,
  maxVerifyBytes = MAX_AUTO_CLEANUP_VERIFY_BYTES,
  _fs = fs
} = {}) {
  if (!Buffer.isBuffer(data)) throw new Error('写入数据必须为 Buffer');
  const realDir = resolveSafeOutputDir(dir, { allowedRoots, _fs });
  if (pendingCleanupArtifacts.length > 0) {
    sweepPendingArtifacts(_fs, {
      maxVerifyBytes,
      respectBackoff: true,
      maxSweepBytes: DEFAULT_AUTO_SWEEP_BYTES
    });
  }
  const safeName = sanitizeSingleFileName(rawFileName);

  const makeCandidate = (attempt) => {
    const candidateName = attempt === 0
      ? safeName
      : buildBudgetedFileName(
        safeName,
        `_${attempt === 1 ? crypto.randomBytes(3).toString('hex') : `${attempt}_${crypto.randomBytes(2).toString('hex')}`}`
      );
    const targetPath = path.join(realDir, candidateName);
    if (path.dirname(targetPath) !== realDir || !isStrictlyInside(realDir, targetPath)) {
      throw new Error(`路径越界拦截：${rawFileName}`);
    }
    return { candidateName, targetPath };
  };

  // L-03：独立保存路径 A 产生的临时清理状态，确保硬链接失败回退到路径 B 直写时绝不丢失告警
  let tempCleanupInfo = null;

  // 路径 A：同目录独占临时文件 + 硬链接原子发布（其他进程绝不会看到未写完的最终文件名）
  if (typeof _fs.linkSync === 'function') {
    const tmpName = `.jm_part_${crypto.randomBytes(8).toString('hex')}.tmp`;
    const tmpPath = path.join(realDir, tmpName);
    let tmpReady = false;
    let tmpFdId = null;
    let fallbackDirect = false;
    let linkedResult = null;
    try {
      tmpFdId = writeAndVerifyExclusive(_fs, tmpPath, data, realDir, { maxVerifyBytes });
      tmpReady = true;
      for (let attempt = 0; attempt < 100; attempt++) {
        const { candidateName, targetPath } = makeCandidate(attempt);
        try {
          _fs.linkSync(tmpPath, targetPath);
          linkedResult = { filePath: targetPath, fileName: candidateName };
          break;
        } catch (e) {
          if (e?.code === 'EEXIST' && collisionPolicy === 'unique') continue;
          if (e?.code === 'EEXIST') throw new Error(`目标文件已存在，拒绝隐式覆盖：${candidateName}`);
          if (e?.code === 'EPERM' || e?.code === 'ENOTSUP' || e?.code === 'EXDEV' || e?.code === 'ENOSYS') {
            fallbackDirect = true;
            break;
          }
          throw e;
        }
      }
      if (!linkedResult && !fallbackDirect) {
        throw new Error(`无法在目录中分配唯一文件名：${safeName}`);
      }
    } finally {
      if (tmpReady) {
        const overCap = Boolean(tmpFdId && tmpFdId.size > maxVerifyBytes);
        const tmpIdentity = (tmpFdId && !overCap)
          ? {
              filePath: tmpPath,
              parentRealDir: realDir,
              dev: tmpFdId.dev,
              ino: tmpFdId.ino,
              size: tmpFdId.size,
              sha256: sha256Hex(data),
              kind: 'linked-temp',
              maxVerifyBytes
            }
          : null;

        if (!tmpIdentity) {
          tempCleanupInfo = {
            cleanupWarning: overCap
              ? `临时文件 ${tmpName} 体积超过自动核验上限，未纳入自动清理，请人工核查`
              : `临时文件 ${tmpName} 无法验证文件身份，未纳入自动清理，请人工核查`,
            leftoverTempPath: tmpPath,
            cleanupRegistered: false,
            cleanupUnverified: true
          };
        } else {
          const rem = verifyAndRemoveWithRetry(_fs, tmpIdentity, { maxRetries: 3, retryDelayMs: 6, maxVerifyBytes });
          if (!rem.removed) {
            const registered = Boolean(!rem.replaced && !rem.unverifiable && recordPendingCleanup(tmpIdentity));
            const errTag = formatSafeErrorCode(rem.error);
            tempCleanupInfo = {
              cleanupWarning: rem.replaced
                ? `临时文件 ${tmpName} 在清理重试期间身份已变更，已停止自动清理`
                : (registered
                    ? `临时文件 ${tmpName} 清理暂时失败（${errTag}），已登记待补偿清理`
                    : `临时文件 ${tmpName} 清理失败（${errTag}）且未满足自动核验条件，未纳入自动清理`),
              leftoverTempPath: tmpPath,
              cleanupRegistered: registered
            };
          }
        }
      }
    }
    if (linkedResult) {
      return tempCleanupInfo ? { ...linkedResult, ...tempCleanupInfo } : linkedResult;
    }
  }

  // 路径 B：不支持硬链接或 linkSync 返回 EPERM 时的严格独占写入回退（保留路径 A 可能产生的临时清理告警）
  for (let attempt = 0; attempt < 100; attempt++) {
    const { candidateName, targetPath } = makeCandidate(attempt);
    try {
      writeAndVerifyExclusive(_fs, targetPath, data, realDir, { maxVerifyBytes });
      return tempCleanupInfo
        ? { filePath: targetPath, fileName: candidateName, ...tempCleanupInfo }
        : { filePath: targetPath, fileName: candidateName };
    } catch (e) {
      if (e?.code === 'EEXIST' && collisionPolicy === 'unique') continue;
      if (e?.code === 'EEXIST') throw new Error(`目标文件已存在，拒绝隐式覆盖：${candidateName}`);
      if (tempCleanupInfo && e && typeof e === 'object') {
        e.tempCleanupWarning = tempCleanupInfo.cleanupWarning;
        e.leftoverTempPath = tempCleanupInfo.leftoverTempPath;
        e.tempCleanupRegistered = tempCleanupInfo.cleanupRegistered;
        e.message = `${e.message}（另：${tempCleanupInfo.cleanupWarning}）`;
      }
      throw e;
    }
  }
  throw new Error(`无法在目录中分配唯一文件名：${safeName}`);
}

// ═══════════════════════════════════════════════════════════════════════════
// 阶段一：本地密文中转保险箱（AES-256-GCM）
// ═══════════════════════════════════════════════════════════════════════════

export class EncryptedImageVault {
  constructor(baseDir) {
    const uniqueSub = `vault_${crypto.randomBytes(6).toString('hex')}`;
    this.vaultDir = path.join(path.resolve(baseDir), uniqueSub);
    fs.mkdirSync(this.vaultDir, { recursive: true });
    this._key = crypto.randomBytes(32);
    this._records = new Map();
    this._destroyed = false;
  }

  _assertAlive() {
    if (this._destroyed || !this._key) {
      throw new Error('加密保险箱已销毁，无法读写');
    }
  }

  storeImage(pageKey, plainBuf, meta = {}) {
    this._assertAlive();
    if (!Buffer.isBuffer(plainBuf) || !plainBuf.length) {
      throw new Error(`页面 ${pageKey} 图片数据为空`);
    }
    const safeKey = String(pageKey).replace(/[^a-zA-Z0-9._-]/g, '_');
    const iv = crypto.randomBytes(12);
    const aadObj = { pageKey: safeKey, ...meta };
    const aadBuf = Buffer.from(JSON.stringify(aadObj), 'utf8');
    const plainHash = sha256Hex(plainBuf);

    const cipher = crypto.createCipheriv('aes-256-gcm', this._key, iv);
    cipher.setAAD(aadBuf);
    const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
    const tag = cipher.getAuthTag();

    const header = Buffer.alloc(4 + 1 + 12 + 16 + 4);
    VAULT_MAGIC.copy(header, 0);
    header.writeUInt8(VAULT_VERSION, 4);
    iv.copy(header, 5);
    tag.copy(header, 17);
    header.writeUInt32BE(aadBuf.length, 33);

    const blob = Buffer.concat([header, aadBuf, ciphertext]);
    const { filePath } = safeWriteFileExclusive(this.vaultDir, `${safeKey}.jmcenc`, blob, { collisionPolicy: 'error' });

    const rec = {
      pageKey: safeKey,
      filePath,
      sha256: plainHash,
      plainBytes: plainBuf.length,
      cipherBytes: blob.length,
      meta: aadObj
    };
    this._records.set(safeKey, rec);
    return rec;
  }

  readImage(pageKey) {
    this._assertAlive();
    const safeKey = String(pageKey).replace(/[^a-zA-Z0-9._-]/g, '_');
    const rec = this._records.get(safeKey);
    if (!rec) throw new Error(`保险箱中不存在页面：${safeKey}`);

    const blob = fs.readFileSync(rec.filePath);
    if (blob.length < 37 || !blob.subarray(0, 4).equals(VAULT_MAGIC)) {
      throw new Error(`密文文件格式损坏：${safeKey}`);
    }
    const ver = blob.readUInt8(4);
    if (ver !== VAULT_VERSION) throw new Error(`不支持的保险箱密文版本：${ver}`);

    const iv = blob.subarray(5, 17);
    const tag = blob.subarray(17, 33);
    const aadLen = blob.readUInt32BE(33);
    const aadStart = 37;
    const aadEnd = aadStart + aadLen;
    if (aadLen > 65536 || aadEnd > blob.length) throw new Error(`密文元数据长度异常：${safeKey}`);

    const aadBuf = blob.subarray(aadStart, aadEnd);
    const ciphertext = blob.subarray(aadEnd);

    const decipher = crypto.createDecipheriv('aes-256-gcm', this._key, iv);
    decipher.setAAD(aadBuf);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

    const actualHash = sha256Hex(plain);
    if (actualHash !== rec.sha256) {
      throw new Error(`页面 ${safeKey} 解密后完整性校验失败（SHA-256 不一致）`);
    }
    return { data: plain, meta: JSON.parse(aadBuf.toString('utf8')), sha256: actualHash };
  }

  stats() {
    let plainBytes = 0;
    let cipherBytes = 0;
    for (const r of this._records.values()) {
      plainBytes += r.plainBytes;
      cipherBytes += r.cipherBytes;
    }
    return {
      count: this._records.size,
      plainBytes,
      cipherBytes,
      vaultDir: this.vaultDir,
      algorithm: 'AES-256-GCM',
      plaintextOnDisk: false
    };
  }

  destroy(log = () => {}) {
    if (this._key) {
      this._key.fill(0);
      this._key = null;
    }
    this._records.clear();
    this._destroyed = true;
    try {
      fs.rmSync(this.vaultDir, { recursive: true, force: true });
    } catch (e) {
      log(`销毁加密保险箱目录失败：${this.vaultDir} — ${e?.message ?? e}`);
    }
  }
}

// ═══════════════════════════════════════════════════════════════════════════
// 阶段二：JMPACK v1 容器（R-M8：明文与容器预算严格分离且前后一致）
// ═══════════════════════════════════════════════════════════════════════════

export function encryptContainer(plainBuf, {
  password,
  fileName = 'output.bin',
  mimeType = 'application/octet-stream',
  iterations = JMPACK_DEFAULT_ITERATIONS,
  extraMeta = {},
  maxPlainBytes = MAX_PLAIN_FILE_BYTES
} = {}) {
  if (!Buffer.isBuffer(plainBuf) || !plainBuf.length) {
    throw new Error('待加密文件内容不能为空');
  }
  if (plainBuf.length > maxPlainBytes) {
    throw new Error(`待加密明文体积（${plainBuf.length}B）超过上限（${maxPlainBytes}B）`);
  }
  const pass = String(password ?? '');
  if (!pass) throw new Error('加密容器必须提供非空密码');

  const iter = Number(iterations);
  if (!Number.isInteger(iter) || iter < JMPACK_MIN_ITERATIONS || iter > JMPACK_MAX_ITERATIONS) {
    throw new Error(`PBKDF2 迭代次数必须在 ${JMPACK_MIN_ITERATIONS}~${JMPACK_MAX_ITERATIONS} 之间`);
  }

  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.pbkdf2Sync(pass, salt, iter, 32, 'sha256');

  const safeExtra = (extraMeta && typeof extraMeta === 'object' && !Array.isArray(extraMeta)) ? extraMeta : {};
  const meta = {
    ...safeExtra,
    fileName: sanitizeSingleFileName(fileName, 'output.bin'),
    mimeType: String(mimeType || 'application/octet-stream'),
    size: plainBuf.length,
    sha256: sha256Hex(plainBuf),
    createdAt: new Date().toISOString()
  };
  const metaBuf = Buffer.from(JSON.stringify(meta), 'utf8');
  if (metaBuf.length > JMPACK_MAX_META_BYTES) {
    key.fill(0);
    throw new Error(`JMPACK 元数据超出长度上限（${JMPACK_MAX_META_BYTES}B）`);
  }
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(metaBuf.length, 0);
  const innerPlain = Buffer.concat([lenBuf, metaBuf, plainBuf]);

  const headerPrefix = Buffer.alloc(38);
  PACK_MAGIC.copy(headerPrefix, 0);
  headerPrefix.writeUInt8(JMPACK_VERSION, 4);
  headerPrefix.writeUInt8(JMPACK_FLAGS_PBKDF2_GCM, 5);
  headerPrefix.writeUInt32BE(iter, 6);
  salt.copy(headerPrefix, 10);
  iv.copy(headerPrefix, 26);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(headerPrefix);
  const ciphertext = Buffer.concat([cipher.update(innerPlain), cipher.final()]);
  const tag = cipher.getAuthTag();
  key.fill(0);

  return {
    buf: Buffer.concat([headerPrefix, tag, ciphertext]),
    meta
  };
}

export function decryptContainer(packBuf, password, {
  maxFileBytes = MAX_PLAIN_FILE_BYTES,
  maxContainerBytes = MAX_CONTAINER_BYTES
} = {}) {
  if (!Buffer.isBuffer(packBuf) || packBuf.length < 58) {
    throw new Error('不是有效的 JMPACK 加密容器');
  }
  const containerCap = Math.min(maxContainerBytes, maxFileBytes + JMPACK_MAX_META_BYTES + 1024);
  if (packBuf.length > containerCap) {
    throw new Error(`JMPACK 容器体积（${packBuf.length}B）超出安全上限（${containerCap}B）`);
  }
  if (!packBuf.subarray(0, 4).equals(PACK_MAGIC)) {
    throw new Error('文件头不匹配（非 JMPACK 格式）');
  }
  const version = packBuf.readUInt8(4);
  const flags = packBuf.readUInt8(5);
  if (version !== JMPACK_VERSION || flags !== JMPACK_FLAGS_PBKDF2_GCM) {
    throw new Error(`不支持的 JMPACK 版本或算法标志（v=${version}, f=${flags}）`);
  }
  const pass = String(password ?? '');
  if (!pass) throw new Error('请输入解密密码');

  const iterations = packBuf.readUInt32BE(6);
  if (iterations < JMPACK_MIN_ITERATIONS || iterations > JMPACK_MAX_ITERATIONS) {
    throw new Error(`异常的 PBKDF2 迭代次数：${iterations}`);
  }
  const salt = packBuf.subarray(10, 26);
  const iv = packBuf.subarray(26, 38);
  const tag = packBuf.subarray(38, 54);
  const headerPrefix = packBuf.subarray(0, 38);
  const ciphertext = packBuf.subarray(54);

  const key = crypto.pbkdf2Sync(pass, salt, iterations, 32, 'sha256');
  let innerPlain;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(headerPrefix);
    decipher.setAuthTag(tag);
    innerPlain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('密码错误或加密容器已被篡改损坏');
  } finally {
    key.fill(0);
  }

  if (innerPlain.length < 4) throw new Error('容器内部数据损坏');
  const metaLen = innerPlain.readUInt32BE(0);
  if (metaLen <= 0 || metaLen > JMPACK_MAX_META_BYTES || (4 + metaLen) > innerPlain.length) {
    throw new Error('容器元数据边界损坏');
  }
  const meta = JSON.parse(innerPlain.subarray(4, 4 + metaLen).toString('utf8'));
  const data = innerPlain.subarray(4 + metaLen);

  // R-M8：显式校验真实解密后明文长度 <= maxFileBytes（不再只检容器长度）
  if (data.length > maxFileBytes) {
    throw new Error(`解密后明文体积（${data.length}B）超出允许上限（${maxFileBytes}B）`);
  }

  if (!meta || typeof meta !== 'object') throw new Error('容器元数据格式非法');
  if (typeof meta.fileName !== 'string' || !meta.fileName.trim()) {
    throw new Error('容器元数据缺少原文件名');
  }
  if (!Number.isInteger(meta.size) || meta.size !== data.length) {
    throw new Error(`解密后文件长度不一致（期望 ${meta.size}B，实际 ${data.length}B）`);
  }
  if (typeof meta.sha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(meta.sha256)) {
    throw new Error('容器元数据缺少合法 SHA-256 摘要');
  }
  const actualSha = sha256Hex(data);
  if (actualSha !== meta.sha256.toLowerCase()) {
    throw new Error('解密后文件 SHA-256 完整性校验失败');
  }

  return {
    data,
    meta: { ...meta, fileName: sanitizeSingleFileName(meta.fileName, 'decrypted.bin') },
    verified: true,
    integrityType: 'aes-gcm+sha256'
  };
}

export function isJmPack(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 58 && buf.subarray(0, 4).equals(PACK_MAGIC);
}

export function isZipBuffer(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 4 && buf.readUInt32LE(0) === 0x04034b50;
}

export function obfuscateFileName(fileName, seed = '') {
  const ext = sanitizeDisguiseExt(path.extname(fileName)) || '.bin';
  const digest = crypto.createHash('sha1').update(`${fileName}|${seed}`).digest('hex').slice(0, 10);
  return `doc_${digest}${ext}`;
}

export function mimeOfExt(fileName) {
  const ext = path.extname(String(fileName || '')).toLowerCase();
  if (ext === '.pdf') return 'application/pdf';
  if (ext === '.cbz') return 'application/vnd.comicbook+zip';
  if (ext === '.zip') return 'application/zip';
  return 'application/octet-stream';
}

export function wrapOutputFile(plainBuf, {
  fileName,
  protection = 'none',
  password = '',
  obfuscateName = false,
  disguiseExt = '',
  maxPlainBytes = MAX_PLAIN_FILE_BYTES
} = {}) {
  const mode = String(protection || 'none').toLowerCase();
  const safeOriginalName = sanitizeSingleFileName(fileName, 'comic.bin');
  const innerName = obfuscateName ? obfuscateFileName(safeOriginalName, 'inner') : safeOriginalName;
  const plainSha256 = sha256Hex(plainBuf);

  if (mode === 'none') {
    return {
      buf: plainBuf,
      fileName: innerName,
      originalFileName: safeOriginalName,
      protection: 'none',
      password: '',
      warning: '',
      sha256: plainSha256,
      plainSha256
    };
  }

  // R-M8：受保护输出前核验明文不超出读取端预算，防止写出无法读回的包
  if (plainBuf.length > maxPlainBytes) {
    throw new Error(`单卷明文体积（${plainBuf.length}B）超过受保护包装可读上限（${maxPlainBytes}B），请调小 maxSizeMB`);
  }

  const finalPass = String(password || '').trim() || generateSafePassword(10);
  const safeExt = sanitizeDisguiseExt(disguiseExt);
  const base = path.basename(innerName, path.extname(innerName)) || 'doc';

  if (mode === 'zip-pass') {
    const memberName = obfuscateName ? innerName : safeOriginalName;
    const zipBuf = zipEncryptedStore([{ name: memberName, data: plainBuf }], finalPass, {
      comment: 'Protected archive by jm-comic-studio'
    });
    const outName = sanitizeSingleFileName(`${base}${safeExt || '.zip'}`, 'protected.zip');
    const warning = isAsciiPassword(finalPass)
      ? ''
      : '检测到非 ASCII 口令：7-Zip / bsdtar 等外部解压工具对传统 ZipCrypto 中文口令编码不一致，建议改用纯 ASCII 口令或 JMPACK 容器。';
    return {
      buf: zipBuf,
      fileName: outName,
      originalFileName: safeOriginalName,
      protection: 'zip-pass',
      password: finalPass,
      warning,
      sha256: sha256Hex(zipBuf),
      plainSha256
    };
  }

  if (mode === 'jmpack') {
    const { buf: packBuf } = encryptContainer(plainBuf, {
      password: finalPass,
      fileName: safeOriginalName,
      mimeType: mimeOfExt(safeOriginalName),
      maxPlainBytes
    });
    const outName = sanitizeSingleFileName(`${base}${safeExt || '.jmpack'}`, 'protected.jmpack');
    return {
      buf: packBuf,
      fileName: outName,
      originalFileName: safeOriginalName,
      protection: 'jmpack',
      password: finalPass,
      warning: '',
      sha256: sha256Hex(packBuf),
      plainSha256
    };
  }

  throw new Error(`未知的防风控包装模式：${protection}（支持 none / zip-pass / jmpack）`);
}

export function unwrapProtectedFile(inputBuf, password, {
  requireEncrypted = true,
  zipLimits = DEFAULT_ZIP_LIMITS,
  maxFileBytes = MAX_PLAIN_FILE_BYTES,
  firstOnly = false
} = {}) {
  if (isJmPack(inputBuf)) {
    const { data, meta, verified, integrityType } = decryptContainer(inputBuf, password, { maxFileBytes });
    return {
      format: 'jmpack',
      integrityType,
      verified,
      files: [{
        fileName: meta.fileName,
        data,
        sha256: sha256Hex(data),
        mimeType: meta.mimeType || mimeOfExt(meta.fileName)
      }]
    };
  }
  if (isZipBuffer(inputBuf)) {
    const entries = zipExtract(inputBuf, {
      password,
      requireEncrypted,
      ...zipLimits,
      maxEntryBytes: Math.min(zipLimits.maxEntryBytes ?? DEFAULT_ZIP_LIMITS.maxEntryBytes, maxFileBytes),
      firstOnly
    });
    return {
      format: 'zip',
      integrityType: 'zip-crc32',
      verified: true,
      files: entries.map((e) => ({
        fileName: sanitizeSingleFileName(e.name, 'extracted.bin'),
        originalMemberName: e.name,
        data: e.data,
        sha256: sha256Hex(e.data),
        crc32: e.crc,
        mimeType: mimeOfExt(e.name)
      }))
    };
  }
  throw new Error('未识别的加密文件格式（仅支持 .jmpack 容器或口令加密 .zip）');
}

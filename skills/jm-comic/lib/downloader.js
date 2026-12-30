// 统一业务编排引擎（v2.2 审计加固版）。
//
// 本轮审计加固项：
// - R-H1：落盘与解密均以原始 allowedOutputRoots 复核安全边界
// - R-H2：多话原子暂存（jobDir/stage）→ 全部成功后统一发布到目标目录，任意失败或取消自动回滚已发布文件，
//         彻底杜绝「有加密文件、无记录、无口令」的脏残留
// - R-M2：runParallelOrAbort 包装所有并行分支（album+probeImageHosts、chapter+scrambleId），
//         任一分支失败立刻 abort 同组控制器并等待兄弟分支完全停止后再抛原始错误；打包循环让出事件循环并复核截止时间
// - R-M3：downloadComic 安全边界（建连 + album + probeImageHosts）接入 JmClient.withAutoReconnect
// - R-M6：返回 emptyChapters / truncatedChapters / failedPages 三类缺失与 deliverySummary，混合空章或截断均标 partial=true
// - R-M7：显式 maxWidth=0 时自适应降质严格保持 lowerW=0（只降质量绝不缩放像素）
// - R-M8/R-M9：对齐 240MiB 明文 / 250MiB 容器预算；buildAndVerifyVolumes 不再保留整批页面 Buffer 引用

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  JmClient,
  JmError,
  DEFAULT_SCRAMBLE_ID,
  SEARCH_SORTS,
  segmentsCount,
  isGifFilename,
  discoverHosts,
  resolveProxy,
  clearRouteCache,
  sleep,
  throwIfAborted
} from './jm-api.js';
import { restoreAndEncode, sharpMissing, warmupSharp } from './descramble.js';
import { buildPdf } from './pdf.js';
import { zipStore } from './zip.js';
import {
  EncryptedImageVault,
  wrapOutputFile,
  unwrapProtectedFile,
  sha256Hex,
  sanitizeDisguiseExt,
  sanitizeSingleFileName,
  allocateUniqueFileName,
  toWellFormedUnicode,
  sliceUnicodeUnits,
  safeWriteFileExclusive,
  assertRegularFileInRoots,
  resolveSafeOutputDir,
  MAX_PLAIN_FILE_BYTES,
  MAX_CONTAINER_BYTES
} from './crypto-vault.js';
import { parseChapterSpec, parsePageRange } from './trigger.js';

export const WORK_ROOT = path.join(os.tmpdir(), 'jm-comic-studio-work');

const ALLOWED_RAW_EXTS = new Set(['.webp', '.jpg', '.jpeg', '.png', '.gif', '.avif']);

function yieldEventLoop() {
  return new Promise((resolve) => setImmediate(resolve));
}

export function makeJobDir(jobId) {
  const dir = path.join(WORK_ROOT, jobId);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function cleanupJobDir(dir, log = () => {}) {
  if (!dir) return;
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch (e) {
    log(`清理临时目录失败：${dir} — ${e?.message ?? e}`);
  }
}

export function pruneWorkRoot({ maxAgeMs = 6 * 3600 * 1000, now = Date.now() } = {}) {
  let removed = 0;
  let entries;
  try { entries = fs.readdirSync(WORK_ROOT, { withFileTypes: true }); }
  catch { return 0; }
  for (const e of entries) {
    if (!e.isDirectory()) continue;
    const full = path.join(WORK_ROOT, e.name);
    try {
      const st = fs.statSync(full);
      if (now - st.mtimeMs > maxAgeMs) {
        fs.rmSync(full, { recursive: true, force: true });
        removed++;
      }
    } catch { /* skip */ }
  }
  return removed;
}

/**
 * 并行分支执行器（修复 R-M2）：
 * 任一分支抛出异常时，立即中止同组 AbortController 并等待所有兄弟分支完全结束后再抛出原始错误。
 */
export async function runParallelOrAbort(parentSignal, taskFns) {
  throwIfAborted(parentSignal);
  const groupAc = new AbortController();
  const onParent = () => groupAc.abort(
    parentSignal.reason || new JmError('任务已取消', { stage: 'aborted', code: 'ABORT_ERR' })
  );
  if (parentSignal) parentSignal.addEventListener('abort', onParent, { once: true });

  let firstError = null;
  const results = new Array(taskFns.length);
  const promises = taskFns.map(async (fn, idx) => {
    try {
      results[idx] = await fn(groupAc.signal);
    } catch (err) {
      if (!firstError) {
        firstError = err;
        groupAc.abort(err);
      }
    }
  });

  try {
    await Promise.allSettled(promises);
  } finally {
    if (parentSignal) parentSignal.removeEventListener('abort', onParent);
  }

  if (firstError) throw firstError;
  throwIfAborted(parentSignal);
  return results;
}

export async function mapLimit(items, limit, fn, signal = null) {
  throwIfAborted(signal);
  const out = new Array(items.length);
  if (!items.length) return out;

  const innerAc = new AbortController();
  const onOuterAbort = () => innerAc.abort(signal.reason || new JmError('任务已取消', { stage: 'aborted', code: 'ABORT_ERR' }));
  if (signal) signal.addEventListener('abort', onOuterAbort, { once: true });

  let cursor = 0;
  let firstError = null;
  const workerCount = Math.max(1, Math.min(limit, items.length));

  const workers = Array.from({ length: workerCount }, async () => {
    for (;;) {
      if (firstError || innerAc.signal.aborted) return;
      const i = cursor++;
      if (i >= items.length) return;
      try {
        out[i] = await fn(items[i], i, innerAc.signal);
      } catch (err) {
        if (!firstError) {
          firstError = err;
          innerAc.abort(err);
        }
        return;
      }
    }
  });

  try {
    await Promise.allSettled(workers);
  } finally {
    if (signal) signal.removeEventListener('abort', onOuterAbort);
  }

  if (firstError) throw firstError;
  throwIfAborted(signal);
  return out;
}

async function retryNonEmpty(fn, { tries = 3, gapMs = 500, signal = null } = {}) {
  let last = null;
  for (let i = 0; i < Math.max(1, tries); i++) {
    throwIfAborted(signal);
    try {
      const v = await fn(signal);
      throwIfAborted(signal);
      if (v !== null && v !== undefined && v !== '') return v;
      last = v;
    } catch (e) {
      if (e instanceof JmError && e.stage === 'aborted') throw e;
      throwIfAborted(signal);
      last = null;
    }
    if (i < tries - 1) {
      await sleep(gapMs, signal, { unref: false });
    }
  }
  return last;
}

function sanitizeFileSegment(text, fallback = 'comic', maxLen = 56) {
  const normalized = toWellFormedUnicode(text)
    .replace(/[\\/:*?"<>|\r\n\t\x00-\x1f]+/g, '_')
    .replace(/\s+/g, ' ')
    .replace(/[. ]+$/g, '')
    .trim();
  // L-02：在字素边界同时约束 UTF-16(96) 与 UTF-8(140) 预算，确保复杂 ZWJ Emoji 加上编号/分卷/扩展名绝不触碰 Windows 255 限制
  const cleaned = sliceUnicodeUnits(normalized, maxLen, {
    maxUtf16Units: 96,
    maxUtf8Bytes: 140
  }).replace(/[. ]+$/g, '').trim();
  return toWellFormedUnicode(cleaned || fallback);
}

function safeRawMemberName(remoteFile, pageNumber) {
  const clean = String(remoteFile ?? '').split(/[?#]/)[0];
  const ext = path.extname(clean).toLowerCase();
  const safeExt = ALLOWED_RAW_EXTS.has(ext) ? ext : '.webp';
  return `${String(pageNumber).padStart(5, '0')}${safeExt}`;
}

// ── 统一搜索与详情 ─────────────────────────────────────────────────────────

export async function searchComics(keyword, {
  page = 1,
  sort = 'mr',
  limit = 10,
  conf = {},
  log = () => {},
  signal = null,
  forceRefresh = false
} = {}) {
  const kw = String(keyword || '').trim();
  if (!kw) throw new JmError('搜索关键词不能为空', { stage: 'search' });
  const run = async (client) => {
    const res = await client.search(kw, { page, sort });
    const cap = Math.max(1, Math.min(40, Number(limit) || 10));
    return {
      keyword: res.keyword,
      page: res.page,
      sort: res.sort,
      sortLabel: SEARCH_SORTS[res.sort] || res.sort,
      total: res.total,
      items: res.list.slice(0, cap),
      route: { host: client.host, proxy: client.proxy, how: client.proxyHow }
    };
  };
  if (forceRefresh) {
    const client = await JmClient.create(conf, { log, signal, forceRefresh: true });
    return run(client);
  }
  return JmClient.withAutoReconnect(conf, { log, signal }, run);
}

export function formatSearchText(data, { showHint = true } = {}) {
  const list = data?.items || [];
  const kw = String(data?.keyword || '').trim();
  if (!list.length) {
    return `没搜到「${kw}」相关的本子，可换更宽泛的关键词或调整排序重试。`;
  }
  const lines = list.map((x, i) => {
    const name = String(x.name || '(无标题)').replace(/\s+/g, ' ').trim().slice(0, 70);
    const author = String(x.author || '').replace(/\s+/g, ' ').trim().slice(0, 22);
    const cat = x.category ? ` (${x.category})` : '';
    return `${i + 1}. ${name}${author ? ` — ${author}` : ''}${cat}  [JM${x.id}]`;
  });
  const meta = `第 ${data.page || 1} 页 · 排序：${data.sortLabel || '最新'} · 共约 ${data.total} 条`;
  return `「${kw}」搜索结果（${meta}）：\n${lines.join('\n')}`
    + (showHint ? '\n\n回复 jm<车牌号> 直接下载，或发「查 jm<车牌号> 详情」查看标签/页数/话数。' : '');
}

export async function getAlbumInfo(id, {
  conf = {},
  log = () => {},
  signal = null,
  includeFirstChapterPages = true,
  forceRefresh = false
} = {}) {
  const cleanId = String(id ?? '').replace(/[^\d]/g, '');
  if (!cleanId) throw new JmError(`无效的车牌号：${id}`, { stage: 'album' });
  const run = async (client) => {
    const album = await client.album(cleanId);
    if (!album) {
      throw new JmError(`JM${cleanId} 取不到内容（车牌号不存在或为私有本子）`, { stage: 'album' });
    }
    let firstChapterPages = null;
    if (includeFirstChapterPages && album.series.length) {
      try {
        const ch = await client.chapter(album.series[0].id);
        firstChapterPages = ch.images.length;
      } catch { /* ignore */ }
    }
    return {
      ...album,
      firstChapterPages,
      route: { host: client.host, proxy: client.proxy, how: client.proxyHow }
    };
  };
  if (forceRefresh) {
    const client = await JmClient.create(conf, { log, signal, forceRefresh: true });
    return run(client);
  }
  return JmClient.withAutoReconnect(conf, { log, signal }, run);
}

export function formatAlbumInfoText(info) {
  const lines = [
    `《${info.name}》 [JM${info.id}]`,
    info.authorText ? `作者：${info.authorText}` : null,
    info.tags?.length ? `标签：${info.tags.slice(0, 12).join(' / ')}` : null,
    `章节：共 ${info.totalChapters} 话`
      + (info.firstChapterPages !== null ? `（第 1 话 ${info.firstChapterPages} 页）` : ''),
    (info.totalViews || info.likes) ? `热度：浏览 ${info.totalViews} · 收藏/赞 ${info.likes}` : null
  ].filter(Boolean);
  if (info.series.length > 1) {
    const preview = info.series.slice(0, 8).map((s) => `  第${s.index}话：${s.name || `JM${s.id}`}`);
    lines.push('目录预览：\n' + preview.join('\n') + (info.series.length > 8 ? `\n  …共 ${info.series.length} 话` : ''));
  }
  return lines.join('\n');
}

export async function doctorCheck({ conf = {}, log = () => {}, signal = null } = {}) {
  const sharpOk = await warmupSharp();
  clearRouteCache();
  const t0 = Date.now();
  const { hosts, warn } = await discoverHosts({ proxy: null, log, signal });
  const route = await resolveProxy(conf, { log, hosts, signal });
  let apiHost = null;
  let version = null;
  let imageHosts = [];
  let apiError = null;
  try {
    const client = new JmClient({ proxy: route.proxy, log, signal, allowAutoProxy: conf.useProxy !== false });
    await client.init({ autoProxy: route, preDiscoveredHosts: hosts });
    await client.probeImageHosts();
    apiHost = client.host;
    version = client.version;
    imageHosts = client.imageHosts.slice(0, 4);
  } catch (e) {
    apiError = e?.message ?? String(e);
  }
  return {
    ok: sharpOk && Boolean(apiHost),
    nodeVersion: process.version,
    sharpOk,
    forkHostsCount: hosts.length,
    forkWarn: warn,
    route,
    apiHost,
    version,
    imageHosts,
    apiError,
    elapsedMs: Date.now() - t0
  };
}

// ── 打包与严格体积复核分卷（修复 M6 / R-M2 / R-M8 / R-M9）──────────────────

function packVolume(encodedPages, { format, title, author, dpi = 150 }) {
  if (format === 'raw') {
    const buf = zipStore(encodedPages.map((p, idx) => ({
      name: safeRawMemberName(p.file, p.pageNumber ?? (idx + 1)),
      data: p.buf
    })));
    return { buf, ext: '.zip', label: 'raw-zip' };
  }
  if (format === 'cbz' || format === 'zip') {
    const extMap = { jpeg: 'jpg', webp: 'webp', png: 'png' };
    const buf = zipStore(encodedPages.map((p, idx) => {
      const pageNo = String(p.pageNumber ?? (idx + 1)).padStart(5, '0');
      const e = extMap[p.format] || 'jpg';
      return { name: `${pageNo}.${e}`, data: p.buf };
    }));
    return { buf, ext: format === 'cbz' ? '.cbz' : '.zip', label: format };
  }
  const built = buildPdf(encodedPages, { title, author, dpi });
  return { buf: built.buf, ext: '.pdf', label: 'PDF' };
}

/**
 * 异步分批构造并落盘暂存每卷（R-M2 让出事件循环并复核截止时间；R-M9 逐卷写完即释放 Buffer 不堆内存）。
 */
async function buildAndStageVolumes(encodedPages, {
  stageDir,
  artifactPrefix,
  maxBytes,
  maxPagesPerVol,
  autoSplit,
  format,
  title,
  author,
  dpi,
  protection,
  password,
  obfuscateName,
  disguiseExt,
  makeRawFileName,
  signal
}) {
  // 受保护模式下同时受读取端明文上限 MAX_PLAIN_FILE_BYTES 约束（R-M8）
  const effectiveMaxBytes = protection === 'none'
    ? maxBytes
    : Math.min(maxBytes, MAX_CONTAINER_BYTES);

  const buildWrappedBatch = (batch, partIdx, totalParts) => {
    throwIfAborted(signal);
    const packed = packVolume(batch, { format, title, author, dpi });
    const pageStart = batch[0].pageNumber;
    const pageEnd = batch[batch.length - 1].pageNumber;
    const rawFileName = makeRawFileName({ partIdx, totalParts, pageStart, pageEnd, ext: packed.ext });
    const wrapped = wrapOutputFile(packed.buf, {
      fileName: rawFileName,
      protection,
      password,
      obfuscateName,
      disguiseExt
    });
    return {
      pageCount: batch.length,
      pageStart,
      pageEnd,
      ext: packed.ext,
      label: packed.label,
      wrapped
    };
  };

  let fitBatches;
  if (!autoSplit) {
    fitBatches = [encodedPages];
  } else {
    const overheadPerVol = protection === 'none' ? 2048 : 8192;
    const safeBudget = Math.max(1024, effectiveMaxBytes - overheadPerVol);
    const roughBatches = [];
    let cur = [];
    let est = 0;

    for (const p of encodedPages) {
      const estPage = p.buf.length + 1024;
      if (cur.length > 0 && (cur.length >= maxPagesPerVol || (est + estPage) > safeBudget)) {
        roughBatches.push(cur);
        cur = [];
        est = 0;
      }
      cur.push(p);
      est += estPage;
    }
    if (cur.length) roughBatches.push(cur);

    fitBatches = [];
    const queue = [...roughBatches];
    while (queue.length) {
      await yieldEventLoop();
      throwIfAborted(signal);
      const batch = queue.shift();
      let probe;
      try {
        probe = buildWrappedBatch(batch, 1, 1);
      } catch (e) {
        if (batch.length > 1 && /超过受保护包装可读上限/.test(String(e?.message))) {
          const mid = Math.floor(batch.length / 2);
          queue.unshift(batch.slice(0, mid), batch.slice(mid));
          continue;
        }
        throw e;
      }
      if (probe.wrapped.buf.length <= effectiveMaxBytes) {
        fitBatches.push(batch);
      } else if (batch.length === 1) {
        const mb = (probe.wrapped.buf.length / 1048576).toFixed(2);
        const cap = (effectiveMaxBytes / 1048576).toFixed(2);
        throw new JmError(
          `第 ${batch[0].pageNumber} 页单页最终体积已达 ${mb}MB，超过单卷上限 ${cap}MB，无法继续分卷`,
          { stage: 'pack' }
        );
      } else {
        const mid = Math.floor(batch.length / 2);
        queue.unshift(batch.slice(0, mid), batch.slice(mid));
      }
    }
  }

  // 逐卷写入暂存目录，写完立即释放 Buffer（R-M9）
  const totalParts = fitBatches.length;
  const staged = [];
  for (let idx = 0; idx < totalParts; idx++) {
    await yieldEventLoop();
    throwIfAborted(signal);
    const vol = buildWrappedBatch(fitBatches[idx], idx + 1, totalParts);
    if (vol.wrapped.buf.length > effectiveMaxBytes) {
      const mb = (vol.wrapped.buf.length / 1048576).toFixed(2);
      const cap = (effectiveMaxBytes / 1048576).toFixed(2);
      throw new JmError(
        autoSplit
          ? `第 ${idx + 1}/${totalParts} 卷最终体积 ${mb}MB 仍超过上限 ${cap}MB`
          : `最终文件体积 ${mb}MB 超过上限 ${cap}MB（已关闭自动分卷；可开启 autoSplit 或调低质量/页数）`,
        { stage: 'pack' }
      );
    }

    const artifactId = `${artifactPrefix}_${idx + 1}`;
    const stageDiskName = `${artifactId}${path.extname(vol.wrapped.fileName) || '.bin'}`;
    const written = safeWriteFileExclusive(stageDir, stageDiskName, vol.wrapped.buf, { collisionPolicy: 'error' });
    const bytes = vol.wrapped.buf.length;
    const meta = {
      artifactId,
      stagePath: written.filePath,
      partIndex: idx + 1,
      totalParts,
      pageStart: vol.pageStart,
      pageEnd: vol.pageEnd,
      pages: vol.pageCount,
      format: vol.label,
      desiredFileName: vol.wrapped.fileName,
      originalFileName: vol.wrapped.originalFileName,
      bytes,
      protection: vol.wrapped.protection,
      password: vol.wrapped.password,
      warning: vol.wrapped.warning || '',
      sha256: vol.wrapped.sha256,
      plainSha256: vol.wrapped.plainSha256
    };
    // 立刻断开大 Buffer 和页面数组引用（R-M9 / L2）
    vol.wrapped = null;
    if (Array.isArray(fitBatches[idx])) {
      for (const p of fitBatches[idx]) {
        if (p && typeof p === 'object') p.buf = null;
      }
    }
    fitBatches[idx] = null;
    staged.push(meta);
  }
  encodedPages.length = 0;
  return staged;
}

// ── 核心下载任务编排 ───────────────────────────────────────────────────────

export async function downloadComic(options = {}) {
  const {
    id,
    chapters = '1',
    pageRange = '',
    format = 'pdf',
    maxPages = 80,
    maxSizeMB = 80,
    autoSplit = true,
    autoCompress = true,
    jpegQuality = 82,
    maxWidth = 1400,
    encryptTransit = true,
    protection = 'none',
    password = '',
    obfuscateName = false,
    disguiseExt = '',
    outputDir = '',
    allowedOutputRoots = null,
    concurrency = 4,
    totalBudgetSec = 300,
    verifyWithSeam = false,
    conf = {},
    log = () => {},
    onProgress = () => {},
    beforePublish = null,
    signal: externalSignal = null,
    _client = null,
    _fs = fs
  } = options;

  const cleanId = String(id ?? '').replace(/[^\d]/g, '');
  if (!cleanId) throw new JmError(`车牌号无效：${id || '(空)'}`, { stage: 'input' });

  const safeDisguiseExt = sanitizeDisguiseExt(disguiseExt);
  const outFormat = ['pdf', 'cbz', 'zip', 'raw'].includes(String(format || '').toLowerCase())
    ? String(format).toLowerCase()
    : 'pdf';

  if (outFormat !== 'raw') {
    await warmupSharp();
    if (sharpMissing()) {
      throw new JmError('缺少 sharp 依赖，请先在项目目录执行 npm install sharp', { stage: 'deps' });
    }
  }

  const ac = new AbortController();
  const budgetMs = Math.max(10, Number(totalBudgetSec) || 300) * 1000;
  const deadlineMs = Date.now() + budgetMs;
  const budgetTimer = setTimeout(() => {
    ac.abort(new JmError(`整趟任务超过 ${Math.round(budgetMs / 1000)} 秒预算，已强制中止`, { stage: 'timeout' }));
  }, budgetMs);

  const onExternalAbort = () => ac.abort(externalSignal.reason || new JmError('用户取消任务', { stage: 'aborted' }));
  if (externalSignal) {
    if (externalSignal.aborted) onExternalAbort();
    else externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }

  const assertNotAbortedOrExpired = () => {
    throwIfAborted(ac.signal);
    if (Date.now() >= deadlineMs) {
      const te = new JmError(`整趟任务超过 ${Math.round(budgetMs / 1000)} 秒预算，已强制中止`, { stage: 'timeout' });
      ac.abort(te);
      throw te;
    }
  };

  const jobId = `${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
  const keepOutput = Boolean(outputDir);
  let jobDir = null;
  let stageDir = null;
  let vault = null;
  let committed = false;
  const publishedPaths = [];

  const emit = (stage, detail = {}) => {
    try { onProgress({ jobId, id: cleanId, stage, ts: Date.now(), ...detail }); } catch { /* ignore */ }
  };

  try {
    assertNotAbortedOrExpired();
    jobDir = makeJobDir(jobId);
    stageDir = resolveSafeOutputDir(path.join(jobDir, 'stage'), { allowedRoots: [jobDir] });
    if (encryptTransit) vault = new EncryptedImageVault(jobDir);

    // 提前验证持久输出目录权限与防链接逃逸（R-H1），但不提前写入任何正式成品（R-H2）
    const finalOutDir = keepOutput
      ? resolveSafeOutputDir(outputDir, { allowedRoots: allowedOutputRoots, _fs })
      : resolveSafeOutputDir(path.join(jobDir, 'out'), { allowedRoots: [jobDir], _fs });

    // ── 安全边界：建连 + album + probeImageHosts（接入 withAutoReconnect，修复 R-M3 / M2 / M4）──
    emit('connect', { message: '正在选择最快线路并建连…' });
    let client;
    let album;

    const fetchEntryMetadata = async (activeClient) => {
      emit('album', { message: `正在读取 JM${cleanId} 详情并并发探活图片 CDN…` });
      const [fetchedAlbum] = await runParallelOrAbort(ac.signal, [
        (groupSignal) => activeClient.album(cleanId, { signal: groupSignal }),
        (groupSignal) => activeClient.probeImageHosts({ signal: groupSignal }).catch((e) => {
          if (e instanceof JmError && e.stage === 'aborted') throw e;
          return null;
        })
      ]);
      if (!fetchedAlbum) {
        throw new JmError(`JM${cleanId} 无法读取（车牌号不存在或已下架）`, { stage: 'album' });
      }
      return { activeClient, fetchedAlbum };
    };

    if (_client) {
      const pair = await fetchEntryMetadata(_client);
      client = pair.activeClient;
      album = pair.fetchedAlbum;
    } else {
      const pair = await JmClient.withAutoReconnect(conf, { log, signal: ac.signal }, fetchEntryMetadata);
      client = pair.activeClient;
      album = pair.fetchedAlbum;
    }

    const selectedIndices = parseChapterSpec(chapters, album.series.length);
    const targetChapters = selectedIndices.map((idx) => album.series[idx - 1]).filter(Boolean);
    if (!targetChapters.length) {
      throw new JmError(`未匹配到任何有效章节（总话数 ${album.series.length}）`, { stage: 'chapter' });
    }

    const maxPagesCap = Math.max(1, Number(maxPages) || 80);
    const maxBytes = Math.max(0.1, Number(maxSizeMB) || 80) * 1024 * 1024;
    const baseQuality = Math.max(30, Math.min(95, Number(jpegQuality) || 82));
    const parsedMaxWidth = Number(maxWidth);
    const baseMaxWidth = Number.isFinite(parsedMaxWidth) && parsedMaxWidth >= 0 ? parsedMaxWidth : 1400;

    const stagedAll = [];
    const chapterReports = [];
    const emptyChapters = [];
    const truncatedChapters = [];
    const allFailedPages = [];
    let totalRequestedPages = 0;
    let totalDeliveredPages = 0;
    let totalEncryptedImages = 0;
    let totalEncryptedBytes = 0;
    let totalPlainBytes = 0;
    const hasExplicitPageRange = Boolean(String(pageRange ?? '').trim());

    for (let cPos = 0; cPos < targetChapters.length; cPos++) {
      throwIfAborted(ac.signal);
      const target = targetChapters[cPos];
      const chapterId = String(target.id || '');
      if (!chapterId) {
        throw new JmError(`本子 JM${cleanId} 第 ${target.index} 话缺少有效章节 ID`, { stage: 'chapter' });
      }
      const chapterLabel = album.series.length > 1 ? `第${target.index}话${target.name ? ` ${target.name}` : ''}` : '';

      emit('chapter', {
        chapterIndex: target.index,
        chapterId,
        chapterLabel,
        message: `获取章节图片列表（${chapterLabel || `JM${chapterId}`}）…`
      });

      // M2：并行拉取 chapter 与 scrambleId，显式透传 groupSignal 到底层 API 调用，快败止损
      const [ch, fetchedScrambleId] = await runParallelOrAbort(ac.signal, [
        (groupSignal) => client.chapter(chapterId, { signal: groupSignal }),
        (groupSignal) => retryNonEmpty(
          (sig) => client.scrambleId(chapterId, { signal: sig }),
          { tries: 3, gapMs: 500, signal: groupSignal }
        )
      ]);

      if (!ch.images.length) {
        log(`章节 ${chapterId} 没有图片（空章节）`);
        emptyChapters.push({ chapterIndex: target.index, chapterId, chapterName: target.name });
        chapterReports.push({
          chapterIndex: target.index,
          chapterId,
          chapterName: target.name,
          totalPagesInChapter: 0,
          downloadedPages: 0,
          deliveredPages: 0,
          failedPages: [],
          restoredPages: 0,
          anomalyPages: 0,
          truncated: false,
          emptyChapter: true,
          volumesCount: 0
        });
        continue;
      }

      const range = parsePageRange(pageRange, ch.images.length);
      if (range.outOfRange) {
        throw new JmError(
          `页码区间「${pageRange}」超出章节 ${chapterId} 有效范围（共 ${ch.images.length} 页）`,
          { stage: 'range' }
        );
      }

      const sliceStart = range.start - 1;
      const requestedEnd = Math.min(ch.images.length, range.end);
      totalRequestedPages += (requestedEnd - sliceStart);

      let sliceEnd = requestedEnd;
      let truncated = false;
      let truncEntry = null;
      if (!autoSplit && (sliceEnd - sliceStart) > maxPagesCap) {
        sliceEnd = sliceStart + maxPagesCap;
        truncated = true;
        // M7：先记录选中页数 selectedPages，实际交付页数 deliveredPages 待本话成功暂存后写入真实值
        truncEntry = {
          chapterIndex: target.index,
          chapterId,
          totalPages: requestedEnd - sliceStart,
          selectedPages: sliceEnd - sliceStart,
          deliveredPages: 0
        };
        truncatedChapters.push(truncEntry);
      }

      const selectedFiles = ch.images.slice(sliceStart, sliceEnd).map((file, offset) => ({
        file,
        pageNumber: sliceStart + offset + 1,
        pageKey: `c${chapterId}_p${String(sliceStart + offset + 1).padStart(5, '0')}`
      }));

      let scrambleId = fetchedScrambleId;
      let scrambleSource = 'site';
      if (scrambleId === null) {
        scrambleId = DEFAULT_SCRAMBLE_ID;
        scrambleSource = 'fallback-const';
        log(`章节 ${chapterId} 未读到 scramble_id，已使用兜底阈值 ${DEFAULT_SCRAMBLE_ID}`);
      }
      const mustRestore = Number(chapterId) >= Number(scrambleId);

      // ── 阶段一（前半）：并发拉图 + AES-256-GCM 加密中转 ──
      emit('fetch-encrypt', {
        chapterId,
        total: selectedFiles.length,
        done: 0,
        message: `正在拉取 ${selectedFiles.length} 张图片并实时 AES-256-GCM 加密中转…`
      });

      let fetchedCount = 0;
      const chapterFailedPages = [];
      const inMemoryPlain = vault ? null : new Map();

      const storedItems = await mapLimit(selectedFiles, Math.max(1, Math.min(8, Number(concurrency) || 4)), async (item, _idx, workerSignal) => {
        try {
          const raw = await client.image(chapterId, item.file, { signal: workerSignal });
          if (vault) {
            const rec = vault.storeImage(item.pageKey, raw, {
              albumId: cleanId,
              chapterId,
              pageNumber: item.pageNumber,
              file: item.file
            });
            totalEncryptedImages++;
            totalEncryptedBytes += rec.cipherBytes;
            totalPlainBytes += rec.plainBytes;
          } else {
            inMemoryPlain.set(item.pageKey, raw);
            totalPlainBytes += raw.length;
          }
          fetchedCount++;
          emit('fetch-encrypt', {
            chapterId,
            total: selectedFiles.length,
            done: fetchedCount,
            failed: chapterFailedPages.length,
            encrypted: Boolean(vault)
          });
          return item;
        } catch (e) {
          if (e instanceof JmError && (e.stage === 'aborted' || e.stage === 'timeout')) throw e;
          const failItem = { chapterId, pageNumber: item.pageNumber, file: item.file, error: e?.message ?? String(e) };
          chapterFailedPages.push(failItem);
          allFailedPages.push(failItem);
          log(`第 ${item.pageNumber} 页（${item.file}）下载失败：${failItem.error}`);
          return null;
        }
      }, ac.signal);

      const okItems = storedItems.filter(Boolean);
      if (!okItems.length) {
        throw new JmError(`章节 ${chapterId} 所选 ${selectedFiles.length} 张图片全部下载失败`, { stage: 'image' });
      }

      // ── 阶段一（后半）：验签解密 → 精确还原 → 一步 sRGB 编码 ──
      const decodeAndEncodeAll = async (quality, widthCap) => {
        throwIfAborted(ac.signal);
        emit('decrypt-restore', {
          chapterId,
          total: okItems.length,
          done: 0,
          quality,
          maxWidth: widthCap,
          message: `正在从加密保险箱解密并精确还原（质量 ${quality}）…`
        });
        let doneCount = 0;
        let restoredCount = 0;
        let anomalyCount = 0;

        const results = await mapLimit(okItems, 3, async (item) => {
          const plainBuf = vault ? vault.readImage(item.pageKey).data : inMemoryPlain.get(item.pageKey);
          if (outFormat === 'raw') {
            doneCount++;
            emit('decrypt-restore', { chapterId, total: okItems.length, done: doneCount });
            return { buf: plainBuf, file: item.file, pageNumber: item.pageNumber, restored: false, format: 'raw' };
          }
          const segs = segmentsCount(chapterId, scrambleId, item.file);
          const enc = await restoreAndEncode(plainBuf, segs, {
            format: 'jpeg',
            quality,
            maxWidth: widthCap,
            mustRestore: isGifFilename(item.file) ? false : mustRestore,
            strategy: 'formula-first',
            verifyWithSeam
          });
          if (enc.restored) restoredCount++;
          if (enc.anomaly) anomalyCount++;
          doneCount++;
          emit('decrypt-restore', { chapterId, total: okItems.length, done: doneCount });
          return {
            buf: enc.buf,
            width: enc.width,
            height: enc.height,
            channels: enc.channels,
            file: item.file,
            pageNumber: item.pageNumber,
            restored: enc.restored,
            segments: enc.segments,
            segmentsSource: enc.segmentsSource,
            format: enc.format
          };
        }, ac.signal);

        return { pages: results.filter(Boolean), restoredCount, anomalyCount };
      };

      let passResult = await decodeAndEncodeAll(baseQuality, baseMaxWidth);
      if (!passResult.pages.length) {
        throw new JmError(`章节 ${chapterId} 图片还原编码全部失败`, { stage: 'encode' });
      }

      const chapterTitle = chapterLabel ? `${album.name} - ${chapterLabel}` : album.name;
      const safeTitle = sanitizeFileSegment(chapterTitle, `JM${cleanId}`);

      // R-M7：显式 maxWidth === 0（禁止缩放）时，自适应降质严格保持 lowerW = 0，只降质量绝不缩放！
      let usedQuality = baseQuality;
      let usedMaxWidth = baseMaxWidth;
      const totalEncodedSize = passResult.pages.reduce((s, p) => s + p.buf.length, 0);
      if (outFormat !== 'raw' && autoCompress && totalEncodedSize > maxBytes * 0.96 && passResult.pages.length <= maxPagesCap) {
        const lowerQ = Math.min(baseQuality, Math.max(30, baseQuality - 18));
        const lowerW = baseMaxWidth === 0 ? 0 : Math.min(baseMaxWidth, 1150);
        if (lowerQ < baseQuality || (baseMaxWidth > 0 && lowerW < baseMaxWidth)) {
          log(`体积约 ${(totalEncodedSize / 1048576).toFixed(2)}MB 超限，释放缓冲并二次解密降质重编（q=${lowerQ}, w=${lowerW}）…`);
          passResult = null;
          passResult = await decodeAndEncodeAll(lowerQ, lowerW);
          usedQuality = lowerQ;
          usedMaxWidth = lowerW;
        }
      }

      throwIfAborted(ac.signal);
      emit('pack', { chapterId, message: `正在打包并暂存（${outFormat.toUpperCase()}）…` });

      const chTag = album.series.length > 1 ? `_Ch${target.index}` : '';
      const makeRawFileName = ({ partIdx, totalParts, pageStart, pageEnd, ext }) => {
        const partTag = totalParts > 1
          ? `_Part${partIdx}of${totalParts}_p${pageStart}-${pageEnd}`
          : (hasExplicitPageRange ? `_p${pageStart}-${pageEnd}` : '');
        return sanitizeSingleFileName(`JM${cleanId}${chTag}_${safeTitle}${partTag}${ext}`);
      };

      const restoredCountFinal = passResult.restoredCount;
      const anomalyCountFinal = passResult.anomalyCount;
      const pagesToPack = passResult.pages;
      passResult = null;

      // R-H2 + R-M9：先全部写入暂存目录并即时释放 Buffer
      const stagedChapter = await buildAndStageVolumes(pagesToPack, {
        stageDir,
        artifactPrefix: `${jobId}_${cPos + 1}`,
        maxBytes,
        maxPagesPerVol: maxPagesCap,
        autoSplit,
        format: outFormat,
        title: chapterTitle,
        author: album.authorText,
        dpi: 150,
        protection,
        password,
        obfuscateName,
        disguiseExt: safeDisguiseExt,
        makeRawFileName,
        signal: ac.signal
      });

      let chapterDeliveredPages = 0;
      for (const s of stagedChapter) {
        chapterDeliveredPages += s.pages;
        totalDeliveredPages += s.pages;
        stagedAll.push({
          ...s,
          chapterIndex: target.index,
          chapterId,
          chapterName: target.name
        });
      }
      // M7：用本话实际暂存交付页数回填截断明细，保证各话之和严格等于 deliverySummary.deliveredPages
      if (truncEntry) {
        truncEntry.deliveredPages = chapterDeliveredPages;
      }

      chapterReports.push({
        chapterIndex: target.index,
        chapterId,
        chapterName: target.name,
        totalPagesInChapter: ch.images.length,
        downloadedPages: okItems.length,
        deliveredPages: chapterDeliveredPages,
        failedPages: chapterFailedPages,
        restoredPages: restoredCountFinal,
        anomalyPages: anomalyCountFinal,
        truncated,
        emptyChapter: false,
        scrambleId,
        scrambleSource,
        usedQuality,
        usedMaxWidth,
        volumesCount: stagedChapter.length
      });
    }

    if (!stagedAll.length) {
      throw new JmError(`JM${cleanId} 所选章节均为空章节，未生成任何文件`, { stage: 'chapter' });
    }

    // ── 最终原子发布阶段（H1 / R-H2 / M1 / M-05）：
    //    发布前回调 beforePublish 申请配额；逐卷让出事件循环、复核取消与截止时间、校验暂存完整度与摘要、原子写盘并在末卷写入后再次复核；
    //    直到通过不可撤销提交点才认定成功，此前任意取消/超预算/超配额/写盘故障均全量回滚已发布文件！──
    assertNotAbortedOrExpired();
    if (typeof beforePublish === 'function') {
      await beforePublish({ count: stagedAll.length, staged: stagedAll });
      assertNotAbortedOrExpired();
    }
    const publishRoots = keepOutput ? allowedOutputRoots : [jobDir];
    const artifacts = [];
    const cleanupWarnings = [];

    for (const s of stagedAll) {
      await yieldEventLoop();
      assertNotAbortedOrExpired();
      const data = fs.readFileSync(s.stagePath);
      if (data.length !== s.bytes || sha256Hex(data) !== s.sha256) {
        throw new JmError(`暂存分卷完整性校验失败：${s.desiredFileName}`, { stage: 'pack' });
      }
      const desiredDiskName = keepOutput
        ? s.desiredFileName
        : `${s.artifactId}${path.extname(s.desiredFileName) || '.bin'}`;
      const written = safeWriteFileExclusive(finalOutDir, desiredDiskName, data, {
        collisionPolicy: 'unique',
        allowedRoots: publishRoots,
        _fs
      });
      publishedPaths.push(written.filePath);

      // L-02：透传临时文件清理告警至日志与成品元数据（不含宿主机绝对路径）
      if (written.cleanupWarning) {
        log(`⚠️ ${written.cleanupWarning}`);
        cleanupWarnings.push(written.cleanupWarning);
      }

      // M1：每卷（含最后一卷）落盘后、进入提交点前再次让出事件循环并复核取消与截止时间
      await yieldEventLoop();
      assertNotAbortedOrExpired();

      const mergedWarning = [s.warning, written.cleanupWarning].filter(Boolean).join('；');
      artifacts.push({
        artifactId: s.artifactId,
        chapterIndex: s.chapterIndex,
        chapterId: s.chapterId,
        chapterName: s.chapterName,
        partIndex: s.partIndex,
        totalParts: s.totalParts,
        pageStart: s.pageStart,
        pageEnd: s.pageEnd,
        pages: s.pages,
        format: s.format,
        filePath: written.filePath,
        fileName: written.fileName,
        originalFileName: s.originalFileName,
        bytes: s.bytes,
        protection: s.protection,
        password: s.password,
        warning: mergedWarning,
        ...(written.cleanupWarning ? { cleanupWarning: written.cleanupWarning } : {}),
        sha256: s.sha256,
        plainSha256: s.plainSha256
      });
    }

    // 不可撤销提交点：此后立即停表拆监听、清理暂存目录避免双份占用（L2）
    assertNotAbortedOrExpired();
    committed = true;
    clearTimeout(budgetTimer);
    if (externalSignal) externalSignal.removeEventListener('abort', onExternalAbort);
    if (stageDir) {
      try { fs.rmSync(stageDir, { recursive: true, force: true }); } catch { /* ignore */ }
    }

    const transitSummary = {
      enabled: Boolean(vault),
      algorithm: vault ? 'AES-256-GCM' : 'none',
      encryptedImages: totalEncryptedImages,
      plainBytes: totalPlainBytes,
      cipherBytes: totalEncryptedBytes,
      plaintextLeftOnDisk: false
    };

    // R-M6：任意失败页、空章节或页数截断均标 partial=true，并清晰给出选择量与交付量
    const partial = allFailedPages.length > 0 || emptyChapters.length > 0 || truncatedChapters.length > 0;
    const deliveredChapters = chapterReports.filter((c) => c.volumesCount > 0).length;
    const deliverySummary = {
      requestedChapters: targetChapters.length,
      deliveredChapters,
      requestedPages: totalRequestedPages,
      deliveredPages: totalDeliveredPages
    };

    const partialReasons = [];
    if (emptyChapters.length) partialReasons.push(`${emptyChapters.length} 话为空章节`);
    if (truncatedChapters.length) partialReasons.push(`${truncatedChapters.length} 话因页数上限截断`);
    if (allFailedPages.length) partialReasons.push(`跳过 ${allFailedPages.length} 张失败图片`);

    emit('done', {
      artifactsCount: artifacts.length,
      partial,
      deliverySummary,
      emptyChapters,
      truncatedChapters,
      failedCount: allFailedPages.length,
      transit: transitSummary,
      message: partial
        ? `部分完成（${partialReasons.join('，')}）：交付 ${deliveredChapters}/${targetChapters.length} 话、${totalDeliveredPages}/${totalRequestedPages} 页，共 ${artifacts.length} 个文件`
        : `完成：交付 ${deliveredChapters}/${targetChapters.length} 话、${totalDeliveredPages} 页，共 ${artifacts.length} 个完整文件`
    });

    return {
      ok: true,
      partial,
      deliverySummary,
      emptyChapters,
      truncatedChapters,
      failedPages: allFailedPages,
      jobId,
      jobDir: keepOutput ? null : jobDir,
      album: {
        id: album.id,
        name: album.name,
        authorText: album.authorText,
        tags: album.tags,
        totalChapters: album.totalChapters
      },
      route: {
        host: client.host,
        proxy: client.proxy,
        how: client.proxyHow
      },
      transit: transitSummary,
      chapters: chapterReports,
      artifacts,
      cleanupWarnings,
      cleanup: () => {
        if (!keepOutput && jobDir) cleanupJobDir(jobDir, log);
      }
    };
  } catch (e) {
    // R-M2：任何异常立即触发任务级取消，终止任何仍在运行的子任务
    ac.abort(e);
    // H1 / R-H2 / M1：提交点前发生任何异常或取消，全量回滚已发布文件，绝不留脏残件
    if (!committed) {
      for (const p of publishedPaths) {
        try {
          if (typeof _fs.rmSync === 'function') _fs.rmSync(p, { force: true });
          else if (typeof _fs.unlinkSync === 'function') _fs.unlinkSync(p);
          else fs.rmSync(p, { force: true });
        } catch (rmErr) {
          log(`回滚已发布文件失败：${p} — ${rmErr?.message ?? rmErr}`);
        }
      }
      if (jobDir) cleanupJobDir(jobDir, log);
    }
    throw e;
  } finally {
    clearTimeout(budgetTimer);
    if (externalSignal) externalSignal.removeEventListener('abort', onExternalAbort);
    if (vault) vault.destroy(log);
    if (keepOutput && jobDir) cleanupJobDir(jobDir, log);
  }
}

/**
 * 端侧解密文件辅助（R-H1 / R-M8 加固）：
 * - 输入/输出全程复核原始允许根，拒绝祖先联接逃逸
 * - 统一明文/容器体积上限
 * - 整批预检防重名 + 失败回滚
 */
export function decryptFileOnDisk(inputPath, password, outputDir = '', {
  allowedInputRoots = null,
  allowedOutputRoots = null,
  requireEncrypted = true,
  maxInputBytes = MAX_CONTAINER_BYTES,
  maxPlainBytes = MAX_PLAIN_FILE_BYTES,
  isolateSubdir = true,
  zipLimits = undefined
} = {}) {
  const { absPath } = assertRegularFileInRoots(inputPath, {
    allowedRoots: allowedInputRoots,
    maxBytes: maxInputBytes
  });
  const raw = fs.readFileSync(absPath);
  const res = unwrapProtectedFile(raw, password, {
    requireEncrypted,
    zipLimits,
    maxFileBytes: maxPlainBytes
  });

  const baseTarget = outputDir ? path.resolve(outputDir) : path.dirname(absPath);
  const safeBaseDir = resolveSafeOutputDir(baseTarget, { allowedRoots: allowedOutputRoots });
  // R-H1：若调用方传入了原始 allowedOutputRoots，后续新建隔离目录与写盘均继续使用原始根复核
  const effectiveOutRoots = (Array.isArray(allowedOutputRoots) && allowedOutputRoots.length > 0)
    ? allowedOutputRoots
    : [safeBaseDir];

  const planned = [];
  const usedLower = new Set();
  for (let i = 0; i < res.files.length; i++) {
    const f = res.files[i];
    // L-01：先为扩展名与去重编号预留 UTF-16/UTF-8 预算再截断，再以最终落盘名去重
    const safeName = allocateUniqueFileName(f.fileName, usedLower, `decrypted_${i + 1}.bin`);
    planned.push({ ...f, safeName });
  }

  let writeDir = safeBaseDir;
  if (isolateSubdir) {
    const subName = `decrypted_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`;
    writeDir = resolveSafeOutputDir(path.join(safeBaseDir, subName), { allowedRoots: effectiveOutRoots });
  }

  const written = [];
  const cleanupWarnings = [];
  try {
    for (const item of planned) {
      const saved = safeWriteFileExclusive(writeDir, item.safeName, item.data, {
        collisionPolicy: isolateSubdir ? 'error' : 'unique',
        allowedRoots: effectiveOutRoots
      });
      if (saved.cleanupWarning) cleanupWarnings.push(saved.cleanupWarning);
      written.push({
        fileName: saved.fileName,
        filePath: saved.filePath,
        bytes: item.data.length,
        sha256: sha256Hex(item.data),
        mimeType: item.mimeType,
        ...(saved.cleanupWarning ? { cleanupWarning: saved.cleanupWarning } : {})
      });
    }
  } catch (e) {
    for (const w of written) {
      try { fs.rmSync(w.filePath, { force: true }); } catch { /* ignore */ }
    }
    if (isolateSubdir) {
      try { fs.rmSync(writeDir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
    throw e;
  }

  return {
    ok: true,
    sourceFormat: res.format,
    integrityType: res.integrityType,
    verified: res.verified,
    outputDir: writeDir,
    files: written,
    cleanupWarnings
  };
}

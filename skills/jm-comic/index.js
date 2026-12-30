// JM 本子 v1.2.0（QQ Agent 技能适配器 — 正式发布版）
//
// 审计加固项：
// - H2：jm_decrypt 改为仅接受「本会话托管文件 ID（fileId）」，严格校验 chatKey 归属与隔离目录，
//       不再允许 LLM 传入任意宿主机路径；外发需单独开启 allowDecryptSend，且检查 sendFile.ok。
// - L2：会话托管目录清扫拒绝符号链接/目录联接与未知命名并附加定时后台清扫（.unref()）；
//       钩子升级为 classifyConversationIntent()，覆盖疑问句/否定句与多消息取消；
//       多卷发送逐卷容错，首卷成功即记冷却并在部分失败时完整汇报已发卷及其口令。

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  searchComics,
  formatSearchText,
  getAlbumInfo,
  formatAlbumInfoText,
  downloadComic,
  decryptFileOnDisk,
  pruneWorkRoot,
  WORK_ROOT
} from './lib/downloader.js';
import { warmupSharp, sharpMissing } from './lib/descramble.js';
import {
  looksLikeEchoOrSystem,
  parseJmId,
  classifyJmIntent,
  classifyConversationIntent,
  parseChapterSpec,
  parsePageRange
} from './lib/trigger.js';
import { resolveSafeOutputDir, safeWriteFileExclusive } from './lib/crypto-vault.js';

export {
  WORK_ROOT,
  looksLikeEchoOrSystem,
  parseJmId,
  classifyJmIntent,
  classifyConversationIntent,
  parseChapterSpec,
  parsePageRange
};

let cfg = () => ({});
let log = () => {};

// ── 限流闸与会话托管加密文件缓存（H2 会话隔离）────────────────────────────
const lastAt = new Map();
const hourly = new Map();
const inflight = new Set();
const lastSearchAt = new Map();

const SESSION_VAULT_ROOT = path.join(os.tmpdir(), 'qq-agent-jm-protected');
const SESSION_FILE_TTL_MS = 30 * 60 * 1000;
const QQ_SESS_DIR_RE = /^[0-9a-f]{16}$/;
const QQ_FILE_RE = /^jmf_[a-z0-9]+_[0-9a-f]{8}\.[a-z0-9]{1,8}$/i;
/** @type {Map<string, { fileId: string, chatKey: string, sessionDir: string, filePath: string, fileName: string, createdAt: number }>} */
const sessionProtectedFiles = new Map();

function isStrictlyInsideDir(rootReal, childReal) {
  const rel = path.relative(rootReal, childReal);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

function sweepSessionFiles(now = Date.now(), { vaultRoot = SESSION_VAULT_ROOT } = {}) {
  let removed = 0;
  for (const [fid, rec] of sessionProtectedFiles.entries()) {
    if (now - rec.createdAt > SESSION_FILE_TTL_MS || !fs.existsSync(rec.filePath)) {
      sessionProtectedFiles.delete(fid);
      try { fs.rmSync(rec.filePath, { force: true }); removed++; } catch { /* ignore */ }
    }
  }
  // R-M9 / L2：不跟随符号链接/目录联接的安全磁盘清扫，严格匹配 hex 目录与 jmf_ 文件名并核验 realpath 归属
  try {
    if (!fs.existsSync(vaultRoot)) return removed;
    const rootLst = fs.lstatSync(vaultRoot);
    if (rootLst.isSymbolicLink() || !rootLst.isDirectory()) return removed;
    const rootReal = fs.realpathSync(vaultRoot);

    for (const sessEntry of fs.readdirSync(rootReal, { withFileTypes: true })) {
      if (!QQ_SESS_DIR_RE.test(sessEntry.name)) continue;
      const sessPath = path.join(rootReal, sessEntry.name);
      try {
        const sLst = fs.lstatSync(sessPath);
        if (sLst.isSymbolicLink() || !sLst.isDirectory()) continue;
        const sessReal = fs.realpathSync(sessPath);
        if (!isStrictlyInsideDir(rootReal, sessReal)) continue;

        for (const f of fs.readdirSync(sessReal, { withFileTypes: true })) {
          if (!QQ_FILE_RE.test(f.name)) continue;
          const full = path.join(sessReal, f.name);
          try {
            const st = fs.lstatSync(full);
            if (st.isSymbolicLink() || !st.isFile()) continue;
            const fullReal = fs.realpathSync(full);
            if (!isStrictlyInsideDir(sessReal, fullReal)) continue;
            if (now - st.mtimeMs > SESSION_FILE_TTL_MS) {
              fs.unlinkSync(fullReal);
              removed++;
            }
          } catch { /* ignore */ }
        }
        try {
          if (fs.readdirSync(sessReal).length === 0 && (now - sLst.mtimeMs > SESSION_FILE_TTL_MS)) {
            fs.rmdirSync(sessReal);
          }
        } catch { /* ignore */ }
      } catch { /* ignore */ }
    }
  } catch { /* ignore */ }
  return removed;
}

const periodicSweepTimer = setInterval(() => {
  try { sweepSessionFiles(); } catch { /* ignore */ }
}, 10 * 60 * 1000);
periodicSweepTimer.unref?.();

function registerSessionProtectedFile(chatKey, srcPath, fileName) {
  sweepSessionFiles();
  const chatHash = crypto.createHash('sha256').update(String(chatKey || 'anon')).digest('hex').slice(0, 16);
  const root = resolveSafeOutputDir(SESSION_VAULT_ROOT);
  const sessionDir = resolveSafeOutputDir(path.join(root, chatHash), { allowedRoots: [root] });
  const fileId = `jmf_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
  const written = safeWriteFileExclusive(sessionDir, `${fileId}${path.extname(fileName) || '.bin'}`, fs.readFileSync(srcPath));
  const rec = {
    fileId,
    chatKey: String(chatKey || ''),
    sessionDir,
    filePath: written.filePath,
    fileName,
    createdAt: Date.now()
  };
  sessionProtectedFiles.set(fileId, rec);
  return rec;
}

function num(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

export function allowedGroups(conf) {
  return String(conf.allowedGroups ?? '')
    .split(/[\s,，;；]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function isAllowedChat(ctx, conf) {
  if (ctx.kind !== 'group') return { ok: true };
  const list = allowedGroups(conf);
  if (!list.length) {
    return { ok: false, reason: '群聊默认关闭：需要在技能设置里把这个群号加进「允许的群号」' };
  }
  if (!list.includes(String(ctx.chatId))) {
    return { ok: false, reason: '这个群不在允许列表里' };
  }
  return { ok: true };
}

function checkRate(ctx, conf) {
  const key = String(ctx.chatKey || '');
  const now = Date.now();
  const cooldown = Math.max(0, num(conf.cooldownSec, 60)) * 1000;
  const last = lastAt.get(key) ?? 0;
  if (cooldown > 0 && now - last < cooldown) {
    const wait = Math.ceil((cooldown - (now - last)) / 1000);
    return `这个会话刚下载过，还要等 ${wait} 秒（设置里的「同一会话下载冷却」）`;
  }
  const limit = Math.max(1, num(conf.maxPerHour, 5));
  const times = (hourly.get(key) ?? []).filter((t) => now - t < 3600000);
  if (times.length >= limit) {
    return `这个会话一小时内已经下过 ${times.length} 本了（上限 ${limit} 本）`;
  }
  return null;
}

function markSent(ctx) {
  const key = String(ctx.chatKey || '');
  const now = Date.now();
  lastAt.set(key, now);
  hourly.set(key, [...(hourly.get(key) ?? []).filter((t) => now - t < 3600000), now]);
  for (const [k, v] of hourly) {
    const alive = v.filter((t) => now - t < 3600000);
    if (!alive.length) hourly.delete(k); else hourly.set(k, alive);
  }
}

export function toFileUri(input) {
  const BS = String.fromCharCode(92);
  let s = String(input || '').trim().split(BS).join('/');
  if (!s) return '';
  if (s.slice(0, 7).toLowerCase() === 'file://') return s;
  const unc = s.startsWith('//');
  const body = unc ? s.slice(2) : s.split('/').filter(Boolean).join('/');
  if (!body) return '';
  const encoded = encodeURI(body).replace(/[?#]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return unc ? `file://${encoded}` : `file:///${encoded}`;
}

/** 解析可用的发送通道：0.5 是 ctx.send 服务对象；0.4 兼容层是 ctx.sender。 */
function resolveSend(ctx) {
  const svc = ctx && ctx.send;
  if (svc && typeof svc.sendSegments === 'function') return (key, segments, options) => svc.sendSegments(key, segments, options);
  if (typeof svc === 'function') return (key, segments, options) => svc(key, segments, options);
  const legacy = ctx && ctx.sender;
  if (legacy && typeof legacy.sendMedia === 'function') return (key, segments, options) => legacy.sendMedia(key, segments, options);
  if (legacy && typeof legacy.sendSegments === 'function') return (key, segments, options) => legacy.sendSegments(key, segments, options);
  return null;
}

export async function sendFile(ctx, filePath, fileName) {
  const kind = ctx.kind === 'private' ? 'private' : 'group';
  const id = Number(ctx.chatId);
  const errors = [];
  const segments = [{ type: 'file', data: { file: toFileUri(filePath), name: fileName } }];

  // 0.5：文件段直接走受控发送队列（transport 的 segmentSupport 含 file:true）。
  const send = resolveSend(ctx);
  if (send) {
    try {
      const receipt = await send(ctx.chatKey, segments, { source: 'jm-comic' });
      if (receipt && receipt.ok === false) {
        const failed = Array.isArray(receipt.failed) && receipt.failed.length
          ? receipt.failed.map((x) => x?.error || x?.text || JSON.stringify(x)).join('；')
          : JSON.stringify(receipt).slice(0, 300);
        errors.push(`file 段: ${failed}`);
      } else {
        return { ok: true, via: 'file-segment', fileId: null };
      }
    } catch (e) {
      errors.push(`file 段: ${e?.message ?? e}`);
    }
  } else {
    errors.push('宿主没有提供发送通道（ctx.send / ctx.sender 都不可用）');
  }

  // 0.4 / 直调环境兜底：OneBot 原生上传接口
  if (ctx.onebot && typeof ctx.onebot.call === 'function') {
    const action = kind === 'private' ? 'upload_private_file' : 'upload_group_file';
    const params = kind === 'private'
      ? { user_id: id, file: filePath, name: fileName }
      : { group_id: id, file: filePath, name: fileName };
    try {
      const r = await ctx.onebot.call(action, params);
      return { ok: true, via: action, fileId: r?.file_id ?? null };
    } catch (e) {
      errors.push(`${action}: ${e?.message ?? e}`);
    }
  }

  if (ctx.onebot && typeof ctx.onebot.sendSegments === 'function') {
    try {
      await ctx.onebot.sendSegments(kind, id, segments);
      return { ok: true, via: 'file-segment', fileId: null };
    } catch (e) {
      errors.push(`file 段(onebot): ${e?.message ?? e}`);
    }
  }

  return { ok: false, via: null, errors };
}

// ── 生命周期 ───────────────────────────────────────────────────────────────

export function setup(api) {
  cfg = api.config;
  log = (msg) => { try { api.log(msg); } catch { /* ignore */ } };

  setupDownloadTool(api);
  setupSearchTool(api);
  setupInfoTool(api);
  setupDecryptTool(api);

  warmupSharp().then((ok) => {
    if (!ok) log('未检测到 sharp：图片还原与打包需要它，请在项目根执行 npm install sharp');
  });

  try {
    const n = pruneWorkRoot();
    if (n) log(`启动清理：删掉 ${n} 个残留的临时目录`);
    sweepSessionFiles();
  } catch { /* ignore */ }
}

export const register = setup;

export function available() {
  if (sharpMissing()) {
    return { ok: false, reason: '缺少 sharp 依赖（项目根执行 npm install sharp 后重启）' };
  }
  return true;
}

// ── 工具 1：下载本子（L2：多卷容错，首卷成功即记冷却并在部分失败时汇报已发卷口令）──

export function setupDownloadTool(api) {
  api.registerTool({
    id: 'jm_download',
    name: '下载禁漫本子',
    description: '按 JM 车牌号下载禁漫本子：先 AES-256-GCM 加密中转拉图，再验签解密精确还原拼图，'
      + '自动降质或分卷打包成正常完整的 PDF/CBZ/ZIP 发到当前聊天。'
      + '支持多话（chapters 如 "1-3" / "all"）和页码区间（pageRange 如 "1-80"）。',
    category: 'media',
    icon: '📚',
    scopes: ['qq.send'],
    parameters: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'JM 车牌号纯数字，例如 "456993"。' },
        chapters: { type: 'string', description: '章节选择：默认 "1"，可填 "2"、"1-3"、"1,3,5" 或 "all"。' },
        pageRange: { type: 'string', description: '页码区间（可选），如 "1-80" 或 "81-160"。' },
        format: { type: 'string', enum: ['pdf', 'cbz', 'zip', 'raw'], description: '输出格式，留空使用技能设置默认值。' },
        protection: { type: 'string', enum: ['none', 'zip-pass', 'jmpack'], description: '防风控包装模式，留空使用技能设置默认值。' }
      },
      required: ['id']
    },
    async execute(ctx, args) {
      const conf = cfg() || {};
      const id = String(args?.id ?? '').replace(/[^\d]/g, '');
      if (!id) return { content: `车牌号无效：${args?.id || '(空)'}，需要纯数字。`, isError: true };

      const allowed = isAllowedChat(ctx, conf);
      if (!allowed.ok) return { content: `没有下载：${allowed.reason}。`, isError: true };

      const key = String(ctx.chatKey || '');
      if (inflight.has(key)) {
        return { content: '这个会话已经有一本在下载中，等它发完再来。', isError: true };
      }
      const rejected = checkRate(ctx, conf);
      if (rejected) return { content: `没有下载：${rejected}。`, isError: true };

      inflight.add(key);
      let res = null;
      try {
        if (conf.notifyStart !== false) {
          try { await ctx.sender.sendTextBatch(ctx.chatKey, [`收到，正在加密拉取并解密还原 JM${id}…`]); }
          catch { /* ignore */ }
        }

        const rawMaxW = conf.maxWidth;
        const maxWidth = (rawMaxW !== undefined && rawMaxW !== '') ? num(rawMaxW, 1400) : 1400;

        res = await downloadComic({
          id,
          chapters: args?.chapters ?? '1',
          pageRange: args?.pageRange ?? '',
          format: args?.format || conf.outputFormat || 'pdf',
          maxPages: num(conf.maxPages, 80),
          maxSizeMB: num(conf.maxSizeMB, 80),
          autoSplit: conf.autoSplit !== false,
          autoCompress: conf.autoCompress !== false,
          jpegQuality: num(conf.jpegQuality, 82),
          maxWidth,
          encryptTransit: conf.encryptTransit !== false,
          protection: args?.protection || conf.protection || 'none',
          password: String(conf.protectionPassword || ''),
          obfuscateName: Boolean(conf.obfuscateName),
          disguiseExt: String(conf.disguiseExt || ''),
          verifyWithSeam: Boolean(conf.verifyWithSeam),
          totalBudgetSec: num(conf.totalBudgetSec, 300),
          conf,
          log
        });

        const sentLines = [];
        const failedLines = [];

        for (const art of res.artifacts) {
          const sent = await sendFile(ctx, art.filePath, art.fileName);
          if (!sent.ok) {
            failedLines.push(`${art.fileName}（发送失败：${sent.errors.join('；')}）`);
            continue;
          }
          try {
            ctx.store?.appendSelf?.(ctx.chatKey, {
              text: `[文件:JM${id} ${art.pages}页${art.totalParts > 1 ? ` Part${art.partIndex}/${art.totalParts}` : ''}]`,
              ts: Date.now(),
              mid: null
            });
          } catch { /* ignore */ }

          // R-M9：登记托管副本（30 分钟到期自动清理），并如实告知
          let managedId = '';
          if (art.protection !== 'none') {
            try {
              managedId = registerSessionProtectedFile(key, art.filePath, art.fileName).fileId;
            } catch { /* ignore */ }
          }

          const mb = (art.bytes / 1048576).toFixed(1);
          let line = `${art.fileName}（${art.pages} 页，${mb}MB`;
          if (art.totalParts > 1) line += `，第 ${art.partIndex}/${art.totalParts} 卷 p${art.pageStart}-${art.pageEnd}`;
          if (art.protection !== 'none') {
            line += `，防风控 ${art.protection}，口令：${art.password}`;
            if (managedId) line += `，本会话解密ID：${managedId}`;
          }
          line += '）';
          if (art.warning) line += ` ⚠️ ${art.warning}`;
          sentLines.push(line);
        }

        // L2：只要至少有一卷成功发出，立即记入本次额度并完整回报已发清单与口令
        if (sentLines.length > 0) {
          markSent(ctx);
        } else {
          return {
            content: `所有分卷均发送失败：\n${failedLines.map((s) => `- ${s}`).join('\n')}`,
            isError: true
          };
        }

        const transitNote = res.transit.enabled
          ? `已通过 AES-256-GCM 加密中转 ${res.transit.encryptedImages} 张图并验签解密还原（中转目录零明文残留）。`
          : '';
        const partialParts = [];
        if (res.emptyChapters?.length) partialParts.push(`${res.emptyChapters.length} 话为空章`);
        if (res.truncatedChapters?.length) partialParts.push(`${res.truncatedChapters.length} 话因上限截断`);
        if (res.failedPages?.length) partialParts.push(`跳过 ${res.failedPages.length} 张失败图片`);
        const ds = res.deliverySummary;
        const deliveryNote = ds
          ? `（交付 ${ds.deliveredChapters}/${ds.requestedChapters} 话 · ${ds.deliveredPages}/${ds.requestedPages} 页）`
          : '';
        const partialDlNote = partialParts.length ? `\n⚠️ 部分完成：${partialParts.join('，')}。` : '';
        const failedSendNote = failedLines.length
          ? `\n⚠️ 以下分卷发送失败：\n${failedLines.map((s) => `- ${s}`).join('\n')}`
          : '';
        const hasManagedCopy = res.artifacts.some((a) => a.protection !== 'none');
        const cleanupNote = hasManagedCopy
          ? '临时中转目录已清理（受保护文件托管副本将在 30 分钟后自动销毁）。'
          : '临时目录已清理。';

        return {
          content: `JM${id}《${res.album.name.slice(0, 48)}》已发送 ${sentLines.length}/${res.artifacts.length} 个文件${deliveryNote}：\n`
            + sentLines.map((s) => `- ${s}`).join('\n')
            + failedSendNote
            + partialDlNote
            + `\n${transitNote}${cleanupNote}不要再复述本子细节。`,
          isError: failedLines.length > 0
        };
      } catch (e) {
        return { content: `下载失败：${e?.message ?? e}`, isError: true };
      } finally {
        inflight.delete(key);
        try { res?.cleanup?.(); } catch { /* ignore */ }
      }
    }
  });
}

// ── 工具 2：搜索本子 ───────────────────────────────────────────────────────

export function setupSearchTool(api) {
  api.registerTool({
    id: 'jm_search',
    name: '搜索本子',
    description: '按关键词/题材/作者搜索禁漫本子，支持翻页（page）与排序（mr最新/mv热门/mp最多图片/tf最多收藏）。',
    category: 'media',
    icon: '🔍',
    parameters: {
      type: 'object',
      properties: {
        keyword: { type: 'string', description: '搜索关键词，按用户原话传。' },
        page: { type: 'integer', description: '页码（默认 1）。' },
        sort: { type: 'string', enum: ['mr', 'mv', 'mp', 'tf'], description: '排序方式。' },
        limit: { type: 'integer', description: '最多返回条数（默认取设置，上限 20）。' }
      },
      required: ['keyword']
    },
    async execute(ctx, args) {
      const conf = cfg() || {};
      const keyword = String(args?.keyword ?? '').trim();
      if (!keyword) return { content: '错误：关键词为空。', isError: true };

      const allowed = isAllowedChat(ctx, conf);
      if (!allowed.ok) return { content: `没有搜索：${allowed.reason}。`, isError: true };

      const key = String(ctx.chatKey || '');
      const cd = Math.max(0, num(conf.searchCooldownSec, 5)) * 1000;
      const now = Date.now();
      const last = lastSearchAt.get(key) || 0;
      if (cd > 0 && now - last < cd) {
        return { content: `刚搜过，${Math.ceil((cd - (now - last)) / 1000)} 秒后再试。`, isError: true };
      }

      try {
        const limit = Math.max(1, Math.min(20, num(args?.limit, num(conf.searchLimit, 8))));
        const data = await searchComics(keyword, {
          page: num(args?.page, 1),
          sort: String(args?.sort || 'mr'),
          limit,
          conf,
          log
        });
        lastSearchAt.set(key, Date.now());
        return { content: formatSearchText(data) };
      } catch (e) {
        return { content: `搜索失败：${e?.message ?? e}`, isError: true };
      }
    }
  });
}

// ── 工具 3：查询本子详情 ───────────────────────────────────────────────────

export function setupInfoTool(api) {
  api.registerTool({
    id: 'jm_info',
    name: '查询本子详情',
    description: '按 JM 车牌号查询标题、作者、标签、总话数、目录与页数，不下载文件也不消耗下载额度。',
    category: 'media',
    icon: 'ℹ️',
    parameters: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'JM 车牌号纯数字。' }
      },
      required: ['id']
    },
    async execute(ctx, args) {
      const conf = cfg() || {};
      const allowed = isAllowedChat(ctx, conf);
      if (!allowed.ok) return { content: `未查询：${allowed.reason}。`, isError: true };
      try {
        const info = await getAlbumInfo(args?.id, { conf, log });
        return { content: formatAlbumInfoText(info) + `\n\n回复 jm${info.id} 即可下载。` };
      } catch (e) {
        return { content: `查询详情失败：${e?.message ?? e}`, isError: true };
      }
    }
  });
}

// ── 工具 4：会话隔离解密防风控文件（H2 / L2）───────────────────────────────

export function setupDecryptTool(api) {
  api.registerTool({
    id: 'jm_decrypt',
    name: '解密本会话防风控文件',
    description: '按本会话下载受保护产物时返回的 fileId（如 jmf_xxx）与密码进行验签解密；严格按会话隔离，不接受任意宿主机路径。',
    category: 'media',
    icon: '🔓',
    scopes: ['qq.send'],
    parameters: {
      type: 'object',
      properties: {
        fileId: { type: 'string', description: '本会话由 jm_download 生成的托管文件 ID（形如 jmf_xxx）。' },
        password: { type: 'string', description: '解密密码。' },
        sendToChat: { type: 'boolean', description: '是否外发到当前聊天（需在技能设置中开启「允许解密后外发文件到聊天」）。' }
      },
      required: ['fileId', 'password']
    },
    async execute(ctx, args) {
      const conf = cfg() || {};
      const allowed = isAllowedChat(ctx, conf);
      if (!allowed.ok) return { content: `未解密：${allowed.reason}。`, isError: true };

      sweepSessionFiles();
      const key = String(ctx.chatKey || '');
      const fileId = String(args?.fileId ?? '').trim();
      const rec = sessionProtectedFiles.get(fileId);
      if (!rec || rec.chatKey !== key) {
        return {
          content: '未解密：找不到该文件 ID，或它不属于当前会话（为保护隐私，本工具只允许解密本会话生成的托管文件 ID）。',
          isError: true
        };
      }

      if (args?.sendToChat && conf.allowDecryptSend !== true) {
        return {
          content: '未外发：技能设置「允许解密后外发文件到聊天」当前为关闭状态，请管理员开启后再试，或仅做本地验签验证。',
          isError: true
        };
      }

      let outDirToClean = '';
      try {
        const res = decryptFileOnDisk(rec.filePath, String(args.password || ''), rec.sessionDir, {
          allowedInputRoots: [rec.sessionDir],
          allowedOutputRoots: [rec.sessionDir],
          requireEncrypted: true,
          isolateSubdir: true
        });
        outDirToClean = res.outputDir;

        const lines = [];
        const sendErrors = [];
        for (const f of res.files) {
          let sendTag = '已通过本地校验';
          if (args?.sendToChat) {
            const sent = await sendFile(ctx, f.filePath, f.fileName);
            if (!sent.ok) {
              sendErrors.push(`${f.fileName}：${sent.errors.join('；')}`);
              sendTag = '外发失败';
            } else {
              sendTag = '已发到当前聊天';
            }
          }
          const verifyText = res.integrityType === 'aes-gcm+sha256'
            ? 'AES-GCM + SHA-256 校验通过'
            : 'ZIP CRC32 校验通过';
          lines.push(`- ${f.fileName}（${(f.bytes / 1048576).toFixed(2)}MB，${verifyText}，${sendTag}）`);
        }

        return {
          content: `解密完成（来源 ${res.sourceFormat}）：\n${lines.join('\n')}`
            + (sendErrors.length ? `\n⚠️ 外发失败：${sendErrors.join('；')}` : ''),
          isError: sendErrors.length > 0
        };
      } catch (e) {
        return { content: `解密失败：${e?.message ?? e}`, isError: true };
      } finally {
        // 清理本次临时解出的明文子目录，不在磁盘留下长期明文
        if (outDirToClean) {
          try { fs.rmSync(outDirToClean, { recursive: true, force: true }); } catch { /* ignore */ }
        }
      }
    }
  });
}

// ── 精准防误触钩子（L2：多条消息按最后一条生效，改进自身消息时间前缀过滤）──

export const hooks = {
  'before-llm-messages': ({ messages, kind, chatId, triggerEntries } = {}) => {
    if (!Array.isArray(messages)) return;
    const conf = cfg() || {};

    if (kind === 'group') {
      const list = allowedGroups(conf);
      if (!list.length || !list.includes(String(chatId))) return;
    }

    const texts = [];
    if (Array.isArray(triggerEntries)) {
      for (const e of triggerEntries) {
        if (!e || e.self === true || !String(e.senderId ?? '').trim()) continue;
        if (looksLikeEchoOrSystem(e.text)) continue;
        texts.push(String(e.text));
      }
    } else {
      const triggerBlock = messages
        .filter((m) => m && m.role === 'user' && typeof m.content === 'string')
        .map((m) => {
          const i = m.content.indexOf('【本次唤醒】');
          if (i < 0) return '';
          const rest = m.content.slice(i + '【本次唤醒】'.length);
          const j = rest.indexOf('【', 1);
          return j > 0 ? rest.slice(0, j) : rest;
        })
        .join('\n');
      for (const line of triggerBlock.split(/\r?\n/)) {
        const cleaned = line.trim();
        if (!cleaned) continue;
        // L2：兼容带时间戳前缀的自己消息，如 "#123 [10:22] 我: ..." 或 "[2026-12-30 10:22] 我: ..."
        const withoutPrefix = cleaned.replace(/^#?\d*\s*(?:\[[^\]]*\]\s*)*/, '');
        if (/^我\s*[:：]/.test(withoutPrefix)) continue;
        if (!looksLikeEchoOrSystem(withoutPrefix)) texts.push(withoutPrefix);
      }
    }

    const intent = classifyConversationIntent(texts);
    if (intent === 'download') {
      messages.push({
        role: 'system',
        content: '[系统] 本条用户消息明确请求下载 JM 车牌号，请调用 jm_download（id 填纯数字，如有章节或页码要求一并填入 chapters/pageRange）。'
      });
    } else if (intent === 'info') {
      messages.push({
        role: 'system',
        content: '[系统] 用户在查询 JM 车牌号的信息/页数/标签，请调用 jm_info 查询详情，不要直接下载。'
      });
    }
  }
};

export const internals = {
  checkRate,
  markSent,
  toFileUri,
  registerSessionProtectedFile,
  sweepSessionFiles,
  sessionProtectedFiles
};

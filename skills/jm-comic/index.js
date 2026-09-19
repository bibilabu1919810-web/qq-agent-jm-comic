// JM 本子（LLM 型技能）：@机器人 + jm车牌号 → 下载 → 还原 → 打包 PDF → 发到当前会话。
//
// ── 为什么是「技能」而不是「插件」────────────────────────────────────────
// 「jm1234567」能写成正则，但"什么时候该干这事"仍然要看模型怎么理解这句话
// （可能是问「jm1234567 是什么」而不是要下载）。所以主体是 registerTool。
// 为了不让"该下的时候模型没下"，额外用 before-llm-messages 钩子在检测到车牌号时
// 往消息里插一条系统指令 —— 触发就变得确定了，而下载本身仍留在工具里
// （钩子有 5 秒超时且禁止发请求，重活只能在工具里干）。
//
// ── 发送必须自己补限频与留档 ─────────────────────────────────────────────
// PDF 是「文件」，核心的 ctx.sender.sendMedia 只支持 image/video/record，
// 没有文件段，所以只能直调 OneBot 的 upload_group_file / upload_private_file。
// 代价是绕过了发送队列 —— 那就在本地把两道闸补回来：
//   ① 每会话冷却 + 每小时上限（比核心队列更早拦）
//   ② 发完手动 appendSelf 留档，否则下一次运行不知道自己发过
// 反过来说，能走 sender 的东西（文字提示）一律走 sender，不重复造轮子。
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { JmClient, JmError, segmentsCount, resolveProxy, discoverHosts } from './lib/jm-api.js';
import { restore, toJpeg, warmupSharp, sharpMissing } from './lib/descramble.js';
import { buildPdf } from './lib/pdf.js';
import { zipStore } from './lib/zip.js';

let cfg = () => ({});
let log = () => {};

/** 临时工作目录：发送完就整个删掉，不留空间占用。 */
export const WORK_ROOT = path.join(os.tmpdir(), 'qq-agent-jm-comic');

/**
 * 判断一条消息是不是"机器人自己发的文件被回执/引用回来的"，而不是用户的新指令。
 *
 * 为什么必须挡：QQ 的「对方已成功接收文件"xxx.pdf"」回执在存档里长这样
 *     { senderId: '<用户QQ>', self: false, text: '[文件JM456993_列車長的小憩.pdf]' }
 * —— 它**带了 senderId**、`self` 是 false、text 里还含车牌号，所以只看这几个字段
 * 会把它当成用户的新指令，机器人就对着自己的回执又下一本（实测反复发生）。
 *
 * 判据是"这条消息的实质内容是不是一次下载请求"：回执/撤回/系统提示都不是。
 */
const ECHO_OR_SYSTEM = [
  /^\[文件[:：]/,                                  // 我自己发送后留的档：[文件:JM456993 16页]
  // QQ 的文件回执：`[文件JM1459184_[蕭腎氪] … slg [AI Generated].pdf]`
  // ⚠️ 文件名里可能**再套方括号**，所以不能写成 `[^\]]*\.(pdf)`（遇到内层 `]` 就断了）。
  //    改成"整个字符串以 [文件 开头、以 .扩展名] 结尾"来判。
  /^\[文件[\s\S]*\.(pdf|zip|cbz|rar|7z|epub)\]$/i,
  /^\[(图片|表情包)[^\]]*\]$/,
  /^\[语音\]$/, /^\[语音\]\s/,
  /^\[视频[:：]/,
  /^\[媒体[^\]]*\]$/,
  /撤回了一条消息/,
  /已成功接收文件/, /成功发送文件/, /对方已拒收/, /文件已过期/, /已过期/,
  /^\[[^\]]*\]$/                                   // 整个消息就是个方括号占位符
];

export function looksLikeEchoOrSystem(text) {
  const t = String(text ?? '').trim();
  if (!t) return true;                             // 空内容不可能是下载请求
  return ECHO_OR_SYSTEM.some((re) => re.test(t));
}

/** 检测车位号的模式。要求 jm/禁漫 与数字紧邻，避免误伤普通句子里的数字。 */
const JM_ID = /\bjm\s*[._-]?\s*(\d{4,9})\b|禁漫\s*[._-]?\s*(\d{4,9})/i;

// ── 限流闸（模块级；热重载会归零，可接受，硬限额由核心发送队列兜底）──
const lastAt = new Map();      // chatKey → ts
const hourly = new Map();      // chatKey → [ts]
const inflight = new Set();    // chatKey → 正在跑，防同一会话并发

function num(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

/** 从一段文本里抠出车牌号。返回 null 表示没提到。 */
export function parseJmId(text) {
  const m = JM_ID.exec(String(text ?? ''));
  return m ? (m[1] || m[2]) : null;
}

/** 代理配置：useProxy 关掉时返回 null（走直连）。 */
function proxyOf(conf) {
  if (conf.useProxy === false) return null;
  return { host: String(conf.proxyHost || '127.0.0.1').trim(), port: num(conf.proxyPort, 7890) };
}

/** 群聊白名单。留空 = 群里一律不响应（fail-closed，避免默认就开到群里）。 */
export function allowedGroups(conf) {
  return String(conf.allowedGroups ?? '')
    .split(/[\s,，;；]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** 会话是否被授权。私聊永远放行；群聊必须在白名单里。 */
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

/** 冷却 + 每小时上限。返回 null 放行，否则返回拒绝原因。 */
function checkRate(ctx, conf) {
  const key = String(ctx.chatKey || '');
  const now = Date.now();

  const cooldown = Math.max(0, num(conf.cooldownSec, 60)) * 1000;
  const last = lastAt.get(key) ?? 0;
  if (cooldown > 0 && now - last < cooldown) {
    const wait = Math.ceil((cooldown - (now - last)) / 1000);
    return `这个会话刚下载过，还要等 ${wait} 秒（设置里的「同一会话冷却」）`;
  }

  const limit = Math.max(1, num(conf.maxPerHour, 3));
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
  // 顺手清陈旧计数，避免长跑进程里 Map 无限增长
  for (const [k, v] of hourly) {
    const alive = v.filter((t) => now - t < 3600000);
    if (!alive.length) hourly.delete(k); else hourly.set(k, alive);
  }
}

/** 建一个本次任务专属的临时目录。 */
export function makeJobDir(jobId) {
  const dir = path.join(WORK_ROOT, jobId);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

/** 整个任务目录删干净。删不掉也不该让任务失败，只记日志。 */
export function cleanupJobDir(dir) {
  if (!dir) return;
  try { fs.rmSync(dir, { recursive: true, force: true }); }
  catch (e) { log(`临时目录清理失败（下次启动会再扫一遍）：${dir} — ${e?.message ?? e}`); }
}

/** 启动时清扫上次残留（进程被强杀时会留下）。 */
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
      if (now - st.mtimeMs > maxAgeMs) { fs.rmSync(full, { recursive: true, force: true }); removed++; }
    } catch { /* 正在被别的任务用 / 权限问题，跳过 */ }
  }
  return removed;
}

/** 有界并发 map —— 一次开几十个 socket 会被 CDN 掐。 */
async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let cursor = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    for (;;) {
      const i = cursor++;
      if (i >= items.length) return;
      out[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return out;
}

/**
 * 重试一个异步操作，直到拿到**非空**结果或次数用尽。
 * 用于 scramble_id 这类"偶尔返回空、但重试就好"的接口。
 */
async function retry(fn, { tries = 3, gapMs = 500, log = () => {} } = {}) {
  let last = null;
  for (let i = 0; i < Math.max(1, tries); i++) {
    try {
      const v = await fn();
      if (v !== null && v !== undefined && v !== '') return v;
      last = v;
    } catch (e) {
      last = null;
      if (i === tries - 1) log(`重试 ${tries} 次都失败：${e?.message ?? e}`);
    }
    if (i < tries - 1) await new Promise((r) => { const t = setTimeout(r, gapMs); t.unref?.(); });
  }
  return last;
}

/** 给一个 Promise 加超时；超时抛 JmError（stage='timeout'）。 */
function withTimeout(promise, ms, message) {  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new JmError(message, { stage: 'timeout' })), ms);
    timer.unref?.();
  });
  // 即使超时了也要把原 Promise 的拒绝吃掉，避免 unhandledRejection
  promise.catch(() => {});
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/** 本地路径 → OneBot 能识别的 file URI（与 core sender.js 的 toFileUri 行为一致）。 */
function toFileUri(input) {  const BS = String.fromCharCode(92);
  let s = String(input || '').trim().split(BS).join('/');
  if (!s) return '';
  if (s.slice(0, 7).toLowerCase() === 'file://') return s;
  const unc = s.startsWith('//');
  const body = unc ? s.slice(2) : s.split('/').filter(Boolean).join('/');
  if (!body) return '';
  const encoded = encodeURI(body).replace(/[?#]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return unc ? `file://${encoded}` : `file:///${encoded}`;
}

/**
 * 把文件发出去。
 *
 * 只能走 OneBot 的文件上传接口 —— 核心的 SendQueue 只支持 image/video/record，
 * **没有文件段**，所以"发一个 PDF"在架构上无法走 ctx.sender。
 * 代价是绕过发送队列的限频与留档，因此在本文件里自己补了两道闸：
 *   · 发送前：checkRate 的每会话冷却 + 每小时上限
 *   · 发送后：手动 appendSelf 留档（见 runJob 第 ⑩ 步）
 *
 * 先试 upload_group_file / upload_private_file（协议端文档里明确支持的通用路径），
 * 失败再退回「file 消息段 + file://」—— 后者在部分协议端上不需要永久落群文件，
 * 但支持度参差，所以只当兜底。
 *
 * @audit-exempt: 文件段不在 SendQueue 能力内，已自行补限频与留档
 */
export async function sendFile(ctx, filePath, fileName) {
  const kind = ctx.kind === 'private' ? 'private' : 'group';
  const id = Number(ctx.chatId);
  const errors = [];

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

  // 兜底：文件消息段
  try {
    const segments = [{ type: 'file', data: { file: toFileUri(filePath), name: fileName } }];
    await ctx.onebot.sendSegments(kind, id, segments);
    return { ok: true, via: 'file-segment', fileId: null };
  } catch (e) {
    errors.push(`file 段: ${e?.message ?? e}`);
  }

  return { ok: false, via: null, errors };
}

// ═══════════════════════════════════════════════════════════════════════════
// 搜索（先搜后下：列候选 → 用户回 jm<码> → 走 jm_download）
// ═══════════════════════════════════════════════════════════════════════════

/** 搜索的冷却表（与下载分开，搜索很轻，不该占下载额度）。 */
const lastSearchAt = new Map();

/**
 * 把搜索结果排版成给模型看的文本。
 *
 * 刻意做成纯函数：格式化逻辑是最容易出错、也最该被测试锁住的部分，
 * 抽出来就能离线断言，不用起网络。
 *
 * @param {{keyword:string, total:number, items:Array}} data
 * @param {{limit:number}} [options]
 */
export function formatSearchResults({ keyword, total, items }, { limit = 8 } = {}) {
  const list = (items || []).slice(0, Math.max(1, limit));
  const kw = String(keyword ?? '').trim();
  if (!list.length) {
    return `没搜到「${kw}」相关的本子。可以换个更宽泛的说法再试一次（禁漫是中文站，中文/日文/英文关键词都能搜）。`;
  }
  const lines = list.map((x, i) => {
    const name = String(x.name ?? '').replace(/\s+/g, ' ').trim().slice(0, 70) || '(无标题)';
    const author = String(x.author ?? '').replace(/\s+/g, ' ').trim().slice(0, 20);
    // 分类/汉化组这类噪声不进结果 —— 模型和用户都只需要"名字 + 车牌号"
    return `${i + 1}. ${name}${author ? ` — ${author}` : ''}  [JM${x.id}]`;
  });
  const more = total > list.length ? `\n（共约 ${total} 个结果，这里只列了前 ${list.length} 个）` : '';
  return `「${kw}」的搜索结果：\n${lines.join('\n')}${more}\n\n`
    + '把这份列表发出去，并告诉对方「回我 jm<车牌号> 就给你下这本」。'
    + '不要自己编车牌号，也不要把链接贴出去。';
}

/**
 * 注册搜索工具。
 * 与下载工具共用"会话白名单"口径，但**不共用下载限流**（搜索很轻，只做防连点冷却）。
 */
export function setupSearchTool(api) {
  api.registerTool({
    id: 'jm_search',
    name: '搜索本子',
    description: '按关键词/类型/题材/作者在禁漫天堂（JM）搜索本子，返回一批候选的【名字 + JM车牌号】。'
      + '当对方想看某个类型但**没给车牌号**时使用（「有没有校园题材的」「帮我找 XX 的本子」「来点 NTR」）。'
      + '关键词用它说的原话，中文/日文/英文都可以，不用翻译。'
      + '把结果列给对方看，并提醒它回「jm<车牌号>」就能下载那本。'
      + '不要自己编车牌号；搜不到就如实说没搜到。'
      + '对方已经给出 jm<数字> 时不要用这个工具，直接用 jm_download。',
    category: 'media',
    icon: '🔍',
    parameters: {
      type: 'object',
      properties: {
        keyword: { type: 'string', description: '搜索关键词：类型/题材/作者/作品名，按对方原话传，不要翻译。' },
        limit: { type: 'integer', description: '最多列几本（默认取技能设置，上限 20）。' }
      },
      required: ['keyword']
    },
    async execute(ctx, args) {
      const conf = cfg() || {};
      const keyword = String(args?.keyword ?? '').trim();
      if (!keyword) return { content: '错误：关键词是空的，把对方想看的类型填进 keyword。', isError: true };

      // 会话授权：与下载同一口径（群聊必须白名单）
      const allowed = isAllowedChat(ctx, conf);
      if (!allowed.ok) return { content: `没有搜索：${allowed.reason}。`, isError: true };

      // 防连点：搜索很轻，只做同会话短冷却
      const key = String(ctx.chatKey || '');
      const cd = Math.max(0, num(conf.searchCooldownSec, 5)) * 1000;
      const now = Date.now();
      const last = lastSearchAt.get(key) || 0;
      if (cd > 0 && now - last < cd) {
        return {
          content: `刚搜过一次，${Math.ceil((cd - (now - last)) / 1000)} 秒后再搜（技能设置里的「搜索冷却」）。`
            + '先把上次的结果报给对方，别连着搜。',
          isError: true
        };
      }

      const limit = Math.max(1, Math.min(20, Number(args?.limit) || num(conf.searchLimit, 8)));
      try {
        const route = await resolveProxy(conf, { log });
        const client = new JmClient({ proxy: route.proxy, log });
        await client.init({ autoProxy: route });
        const r = await client.search(keyword, 1);
        lastSearchAt.set(key, Date.now());
        // 顺手清陈旧键，避免长跑进程里 Map 无限增长
        for (const [k, t] of lastSearchAt) if (now - t > 3600_000) lastSearchAt.delete(k);

        if (!r.list.length) {
          return { content: formatSearchResults({ keyword, total: 0, items: [] }, { limit }), isError: false };
        }
        return { content: formatSearchResults({ keyword, total: r.total, items: r.list }, { limit }) };
      } catch (e) {
        const msg = e instanceof JmError ? e.message : String(e?.message ?? e);
        const hint = (e instanceof JmError && e.stage === 'proxy')
          ? '（检查技能设置里的代理，或确认 VPN / Clash 是否在运行）'
          : '';
        return { content: `搜索失败：${msg}${hint}`, isError: true };
      }
    }
  });
}

// ═══════════════════════════════════════════════════════════════════════════
// 生命周期
// ═══════════════════════════════════════════════════════════════════════════

export function setup(api) {
  cfg = api.config;
  log = (msg) => { try { api.log(msg); } catch { /* 日志失败不该影响下载 */ } };

  // ⚠️ 必须显式注册工具：加载器只调 setup/register，不会自动去调 setupTools
  setupTools(api);
  setupSearchTool(api);

  // sharp 是可选依赖，异步加载；加载完 available() 才准
  warmupSharp().then((ok) => {
    if (!ok) log('未检测到 sharp：图片还原与 PDF 打包需要它，请在项目根执行 npm install sharp');
  });

  // 启动时清一次上次残留（进程被强杀会留下）
  try {
    const n = pruneWorkRoot();
    if (n) log(`启动清理：删掉 ${n} 个残留的临时任务目录`);
  } catch { /* 临时目录不可写不该拦住技能加载 */ }
}

export const register = setup;   // 兼容 register(api) 写法

/**
 * 自检必须是**同步**的：返回 Promise 会被当成「可用」。
 * 只在「确定缺 sharp」时说不可用；探测还没结束时乐观放行，
 * 否则技能会在启动瞬间被判不可用、界面闪一下错误。
 */
export function available() {
  if (sharpMissing()) {
    return { ok: false, reason: '缺少 sharp 依赖（项目根执行 npm install sharp 后重启）' };
  }
  return true;
}

// ═══════════════════════════════════════════════════════════════════════════
// 工具
// ═══════════════════════════════════════════════════════════════════════════

export function setupTools(api) {
  api.registerTool({
    id: 'jm_download',
    name: '下载禁漫本子',
    description: '按车牌号从禁漫天堂（JM）下载本子，还原被打乱的图片，打包成一个 PDF 发到当前聊天。'
      + '当消息里出现「jm+数字」「JM+数字」「禁漫+数字」（例如 jm1234567、JM 350234）时使用，'
      + '数字就是车牌号，直接填进 id，不要加 jm 前缀。'
      + 'id 只填数字；用户说了具体第几话/第几章时才填 chapter，否则留空取第一话。'
      + '这个工具会自己把 PDF 发出去，你不要再用 send_message 复述本子内容。'
      + '闲聊、问「jm是什么」、或数字明显不是车牌号时不要调用。',
    category: 'media',
    icon: '📚',
    parameters: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'JM 车牌号，纯数字，例如 "350234"。' },
        chapter: { type: 'integer', description: '要下第几话（从 1 开始）。只有用户明确说要第几话时才填，否则留空下第一话。' }
      },
      required: ['id']
    },
    async execute(ctx, args) {
      const conf = cfg() || {};
      const rawId = String(args?.id ?? '').trim();
      const id = rawId.replace(/[^\d]/g, '');
      if (!id) return { content: `车牌号不对：${rawId || '(空)'}。我只认纯数字，例如 350234。`, isError: true };

      // ① 会话授权：群聊必须白名单
      const allowed = isAllowedChat(ctx, conf);
      if (!allowed.ok) {
        return { content: `没有下载：${allowed.reason}。`, isError: true };
      }

      // ② 限流
      const key = String(ctx.chatKey || '');
      if (inflight.has(key)) {
        return { content: '这个会话已经有一本在下载了，等它发完再来。', isError: true };
      }
      const rejected = checkRate(ctx, conf);
      if (rejected) return { content: `没有下载：${rejected}。`, isError: true };

      inflight.add(key);
      const jobId = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
      const jobDir = makeJobDir(jobId);

      try {
        // 总时长上限：工具不能让模型无限等下去。
        // 单步已有各自的超时，这里防的是"某条链路一直慢慢磨"累积成几分钟没响应。
        const budgetMs = Math.max(60, num(conf.totalBudgetSec, 240)) * 1000;
        const result = await withTimeout(
          runJob({ ctx, conf, id, chapter: args?.chapter, jobDir, jobId }),
          budgetMs,
          `整趟下载超过 ${Math.round(budgetMs / 1000)} 秒还没完成，已中止。`
          + '可以调小「单本页数上限」再试，或换个时间（线路速度波动很大）'
        );
        markSent(ctx);
        return { content: result };
      } catch (e) {
        const msg = e instanceof JmError ? e.message : String(e?.message ?? e);
        // 网络类错误给出可操作的提示
        const hint = (e instanceof JmError && e.stage === 'proxy')
          ? '（检查技能设置里的代理，或确认 VPN 是否在运行 —— 也可以试试关掉「自动使用代理」走直连）'
          : '';
        return { content: `下载失败：${msg}${hint}`, isError: true };
      } finally {
        inflight.delete(key);
        // 无论成败都把临时文件删掉 —— 这是"不占空间"的关键
        cleanupJobDir(jobDir);
      }
    }
  });
}

/**
 * 跑一趟完整流程。抛错由上层兜成 isError，这里只负责干活。
 * @returns {Promise<string>} 给模型看的结论文本
 */
async function runJob({ ctx, conf, id, chapter, jobDir, jobId }) {
  // ⓪ 前置：缺 sharp 就早点说清楚。
  //    否则会先跑完几十个网络请求，最后报一句"检查代理是否稳定"——
  //    指向完全错误的方向（实测踩过）。
  if (sharpMissing()) {
    throw new JmError('缺少 sharp 依赖，无法还原图片和打包 PDF。在项目根执行 npm install sharp 后重启即可。', { stage: 'deps' });
  }

  const maxPages = Math.max(1, num(conf.maxPages, 80));
  const maxBytes = Math.max(1, num(conf.maxSizeMB, 80)) * 1024 * 1024;

  // ① 先吱一声，避免长时间静默让人以为机器人死了
  if (conf.notifyStart !== false) {
    try { await ctx.sender.sendTextBatch(ctx.chatKey, [`收到，正在下载 JM${id}…`]); }
    catch { /* 提示发不出去不该拦下载 */ }
  }

  // ② 建连：分流表 → 代理/直连测速择优 → 选线路 → 读 setting
  //
  // 顺序很重要：代理测速要拿真实的 JM 域名来测，所以先拉分流表拿候选域名。
  // 之前的顺序是"先定代理再拉表"，导致测速没有目标域名可用。
  const { hosts, warn } = await discoverHosts({ proxy: null, log });
  if (warn) log(warn);

  // 代理 vs 直连实测比一次，选快的 —— 实测走 Clash 比直连快 3 倍，
  // 而"直连有时也能通"，所以不能只判能不能连。
  const route = await resolveProxy(conf, { log, hosts });
  const client = new JmClient({ proxy: route.proxy, log });
  await client.init({ autoProxy: route, preDiscoveredHosts: hosts });
  log(`本次连接方式：${client.proxyHow}${client.proxy ? `（${client.proxy.host}:${client.proxy.port}）` : '（直连）'}`);

  // ③ 本子详情
  const album = await client.album(id);
  if (!album || !album.name) {
    throw new JmError(`JM${id} 取不到内容 —— 车牌号可能不存在，或属于需要登入的私有本子`, { stage: 'album' });
  }

  // ④ 选章节：series 里是各话，单章本子时为空（图片直接挂在本子 id 下）
  const series = Array.isArray(album.series) ? album.series : [];
  const wantChapter = Math.max(1, num(chapter, 1));
  const target = series.length >= 1 ? (series[wantChapter - 1] || series[0]) : null;
  const chapterId = target?.id ?? id;
  const chapterName = String(target?.name || '').trim();

  const ch = await client.chapter(chapterId);
  if (!ch.images.length) {
    throw new JmError(`JM${id} 的这个章节没有图片（可能是私有本子或已被移除）`, { stage: 'chapter' });
  }

  // ⑤ 取 scramble_id —— 它决定 `aid >= scramble_id`（这本被打乱了，必须还原）。
  //    这个接口实测会间歇性失败（返回非预期内容），所以重试几次；
  //    实在拿不到就让 mustRestore 保持 null，退回置信度门限兜底。
  const scrambleId = await retry(() => client.scrambleId(chapterId), { tries: 3, gapMs: 600, log });
  if (scrambleId === null) {
    log(`JM${id} 重试 3 次仍没读到 scramble_id，改由置信度门限判断是否还原`);
  } else {
    log(`scramble_id=${scrambleId}，aid=${id} → ${Number(id) >= Number(scrambleId) ? '这本被打乱，一定还原' : '这本未打乱，不做还原'}`);
  }
  // null = 不知道；true/false = 站点明确表态
  const mustRestore = scrambleId === null ? null : Number(id) >= Number(scrambleId);

  // ⑤.5 图片域名探活：/setting 给的 img_host 是动态的，其中一部分国内直连会挂到超时。
  //       不先探一遍的话，每张图都要在不通的域名上白等一轮，几十页能把任务拖死。
  await client.probeImageHosts();

  // ⑥ 逐张下载 + 还原
  //
  // imageMode 决定这一步做不做分段还原：
  //   'restore'（默认）→ 还原后转 JPEG 打成 PDF
  //   'raw'           → 完全不解码，原始 webp/png 直接打包成 zip
  // 后者是给"只发给信任的群、不想冒段数判错风险"的场景准备的逃生口。
  const imageMode = String(conf.imageMode || 'restore').toLowerCase() === 'raw' ? 'raw' : 'restore';
  const files = ch.images.slice(0, maxPages);
  const truncated = ch.images.length > files.length;
  let failed = 0;
  let notRestored = 0;      // 判定为"没被打乱"或"切不了"的张数
  let lowConfidence = 0;    // 还原了，但最佳段数优势不大 —— 值得留意
  if (imageMode === 'raw') log('imageMode=raw：不做分段还原，原图打包 zip');

  const pageBufs = await mapLimit(files, 4, async (file, i) => {
    try {
      const raw = await client.image(id, file);
      if (imageMode === 'raw') return { buf: raw, file, segments: 0, restored: false };
      const segs = scrambleId === null ? 0 : segmentsCount(id, scrambleId, file);
      const r = await restore(raw, segs, { mustRestore });
      if (!r.restored) notRestored++;
      else if (r.confidence < 2.5) lowConfidence++;
      return { buf: r.buf, file, segments: r.segments, restored: r.restored };
    } catch (e) {
      failed++;
      log(`第 ${i + 1} 张（${file}）失败：${e?.message ?? e}`);
      return null;
    }
  });

  const okPages = pageBufs.filter(Boolean);
  if (!okPages.length) {
    throw new JmError('所有图片都下载失败了 —— 检查代理是否稳定，或换个时间再试', { stage: 'image' });
  }

  const title = chapterName ? `${album.name} - ${chapterName}` : String(album.name);
  const safeTitle = String(title).replace(/[\\/:*?"<>|\r\n]/g, '_').slice(0, 60) || `JM${id}`;

  // ⑦⑧ 打包：restore 模式打 PDF，raw 模式打 zip
  let packBuf = null;
  let fileName = '';
  let itemLabel = '';

  if (imageMode === 'raw') {
    // 原图直接进 zip（stored 不压缩 —— 图片本来就压过了）
    packBuf = zipStore(okPages.map((p, i) => ({
      name: String(p.file || `${String(i + 1).padStart(5, '0')}.webp`),
      data: p.buf
    })));
    fileName = `JM${id}_${safeTitle}.zip`.slice(0, 120);
    itemLabel = 'zip';
  } else {
    // 统一转 JPEG（PDF 的 DCTDecode 需要），顺带降分辨率控制体积
    const jpegPages = await mapLimit(okPages, 3, async (p) => {
      try {
        const j = await toJpeg(p.buf, { quality: 82, maxWidth: 1400 });
        return { buf: j.buf, width: j.width, height: j.height };
      } catch (e) {
        log(`转 JPEG 失败（${p.file}）：${e?.message ?? e}`);
        return null;
      }
    });
    const pages = jpegPages.filter(Boolean);
    if (!pages.length) throw new JmError('图片全部转换失败', { stage: 'pdf' });
    const built = buildPdf(pages, { title, dpi: 150 });
    packBuf = built.buf;
    fileName = `JM${id}_${safeTitle}.pdf`.slice(0, 120);
    itemLabel = 'PDF';
  }

  if (packBuf.length > maxBytes) {
    const mb = (packBuf.length / 1024 / 1024).toFixed(1);
    const cap = (maxBytes / 1024 / 1024).toFixed(0);
    throw new JmError(
      `${itemLabel} 有 ${mb}MB，超过设置上限 ${cap}MB。`
      + `这本共 ${ch.images.length} 页，可以调小「单本页数上限」或调低图片质量后再试`,
      { stage: 'pack' }
    );
  }

  // ⑨ 落盘 + 发送
  const filePath = path.join(jobDir, `${jobId}${path.extname(fileName) || '.bin'}`);
  fs.writeFileSync(filePath, packBuf);

  const sent = await sendFile(ctx, filePath, fileName);
  if (!sent.ok) {
    throw new JmError(`文件发送失败：${sent.errors.join('；')}`, { stage: 'send' });
  }

  // ⑩ 留档 —— 绕过了发送队列，这一步必须自己补，
  //    否则下一次运行不知道自己发过，可能重复发
  try {
    ctx.store?.appendSelf?.(ctx.chatKey, {
      text: `[文件:JM${id} ${okPages.length}页]`,
      ts: Date.now(),
      mid: null
    });
  } catch { /* 留档失败不影响已经发出去的文件 */ }

  const notes = [];
  if (series.length > 1) notes.push(`共 ${series.length} 话，这次发的是第 ${wantChapter} 话`);
  if (truncated) notes.push(`原 ${ch.images.length} 页，按上限只取了前 ${okPages.length} 页`);
  if (failed) notes.push(`${failed} 张图下载失败已跳过`);
  if (imageMode === 'raw') notes.push('按设置未做还原，发的是原图 zip');

  // 还原情况必须如实汇报 —— 这是"发出去的画面对不对"的唯一凭据
  const warnings = [];
  if (lowConfidence > 0) {
    warnings.push(`⚠️ 有 ${lowConfidence} 张的段数判得不够确定（最佳与次优差距小），`
      + '如果画面上确实有错位条纹，请把车牌号反馈给开发者');
  }
  if (imageMode !== 'raw' && notRestored === okPages.length && okPages.length > 0) {
    warnings.push(`⚠️ 全部 ${okPages.length} 页都没做还原（判定为未被切分）。`
      + '如果画面上确实是错位条纹，说明判定错了，请反馈车牌号');
  }

  return `JM${id} 已下载并作为 ${itemLabel} 发到当前聊天：`
    + `《${String(album.name).slice(0, 40)}》${chapterName ? ` 第${wantChapter}话 ${chapterName}` : ''}，`
    + `${okPages.length} 页，${(packBuf.length / 1024 / 1024).toFixed(1)}MB。`
    + (notes.length ? `（${notes.join('；')}）` : '')
    + (warnings.length ? `\n${warnings.join('\n')}` : '')
    + ' 临时文件已清理。不要再用 send_message 复述本子内容。';
}

// ═══════════════════════════════════════════════════════════════════════════
// 钩子：让触发变确定
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 在消息发给模型之前，若**本次触发的那条消息**里就是「jm+数字」，插一条系统指令。
 *
 * ── 为什么必须只看 triggerEntries，不能扫整个 userPrompt ──────────────────
 * `messages[1]` 是整个用户提示词，**包含聊天记录上下文**。早先我图省事写成
 * "扫 messages 全文里有没有 jm 车牌号"，结果：只要历史里出现过车牌号，
 * 之后**任何一条**消息（比如 QQ 的"对方已成功接收文件"回执）都会命中，
 * 于是机器人对着回执又下一本 —— 用户实际踩到过。
 *
 * 判据必须是"**这条新消息**要下本子"，而不是"上下文里提到过本子"。
 * triggerEntries 正好就是本次触发的那几条，所以只扫它们。
 *
 * 为什么需要这个钩子：光靠工具描述，模型有可能把「jm1234567」当成普通提问而跳过。
 * 钩子只做一件轻量的事（改消息数组），符合钩子约束：不发请求、不发消息、不重试。
 */
export const hooks = {
  'before-llm-messages': ({ messages, kind, chatId, triggerEntries } = {}) => {
    if (!Array.isArray(messages)) return;
    const conf = cfg() || {};

    // 群聊未授权时连提示都不插，省得模型在没开的群里多嘴
    if (kind === 'group') {
      const list = allowedGroups(conf);
      if (!list.length || !list.includes(String(chatId))) return;
    }

    // 只认本次触发的那几条消息。
    //
    // 拿不到 triggerEntries 时**退回逐条 user 消息扫描**（兼容没补传该字段的核心版本）：
    // 新版的 messages 只有 [system, user] 两条，扫 user 那条等于扫整个提示词（含聊天记录），
    // 所以这条回退路径仍然可能对"上下文里提到过车牌号"的无关消息误触发 ——
    // 但比完全不触发强。核心已补传 triggerEntries，正常情况下走的是上面那条精确路径。
    const entries = Array.isArray(triggerEntries) ? triggerEntries : null;
    let hit;
    if (entries) {
      hit = entries.some((e) => {
        if (!e) return false;
        // 自己发的消息不算
        if (e.self === true) return false;
        // 无发送者的系统消息不算
        if (!String(e.senderId ?? '').trim()) return false;
        // ★ 回执/引用回自己文件的不算 —— 这是"对着自己的回执又下一本"的根因，
        //   详见 looksLikeEchoOrSystem 的注释（它会带 senderId 且含车牌号）
        if (looksLikeEchoOrSystem(e.text)) return false;
        return parseJmId(e.text) !== null;
      });
    } else {
      // 兜底：拿不到 triggerEntries 时（旧核心不会传这个字段），
      // **只扫提示词里的【本次唤醒】那一段**，它是 triggerEntries 逐条渲染出来的，
      // 语义完全等价于"本次触发的那几条消息"。
      //
      // ⚠️ 千万别退回"扫整个 userPrompt"：那里面含【过去状态】的聊天记录，
      // 只要历史里出现过车牌号，之后任何一条消息（包括 QQ 的"已成功接收文件"回执）
      // 都会命中 —— 这正是"机器人对着自己的回执反复重下同一本"的根因。
      const triggerBlock = messages
        .filter((m) => m && m.role === 'user' && typeof m.content === 'string')
        .map((m) => {
          const i = m.content.indexOf('【本次唤醒】');
          if (i < 0) return '';
          const rest = m.content.slice(i + '【本次唤醒】'.length);
          const j = rest.indexOf('【', 1);          // 下一个段落起点
          return j > 0 ? rest.slice(0, j) : rest;
        })
        .join('\n');
      if (!triggerBlock.trim()) return;            // 连【本次唤醒】都找不到就不插
      hit = triggerBlock
        .split(/\r?\n/)
        // 逐行判断：每行的形态是 `#123 [名字] 内容` 或 `#123 我: 内容`
        .filter((line) => line.trim())
        .some((line) => {
          if (looksLikeEchoOrSystem(line.replace(/^#?\d*\s*/, ''))) return false;
          // 自己说过的话不算（渲染成「我: …」）
          if (/^\s*#?\d*\s*我\s*[:：]/.test(line)) return false;
          return parseJmId(line) !== null;
        });
    }
    if (!hit) return;

    messages.push({
      role: 'system',
      content: '[系统] 这条消息里出现了禁漫车牌号。你必须立刻调用 jm_download 工具下载并发送，'
        + 'id 填那串数字本身（不要带 jm 前缀）。不要自己编本子内容，也不要只是口头答应。'
    });
  }
};

export const internals = { mapLimit, toFileUri, proxyOf, checkRate, markSent };

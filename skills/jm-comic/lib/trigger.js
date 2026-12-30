// 意图识别、指令解析与防误触发工具（v2.1 审计加固版）。
//
// 审计加固项：
// - L2：全面收紧否定/疑问句边界（如「jm123456 能下载吗」「不要再下载 jm123456」不再误归下载）；
//       新增 classifyConversationIntent() 按最后一条相关消息生效，支持后续消息取消前面的下载意图。
// - M8：parsePageRange 统一越界策略，显式返回 outOfRange 标记，绝不将越界单页静默钳位成最后一页。

const ECHO_OR_SYSTEM = [
  /^\[文件[:：]/,
  /^\[文件[\s\S]*\.(pdf|zip|cbz|rar|7z|epub|jmpack|dat|bin)\]$/i,
  /^\[(图片|表情包)[^\]]*\]$/,
  /^\[语音\]$/, /^\[语音\]\s/,
  /^\[视频[:：]/,
  /^\[媒体[^\]]*\]$/,
  /撤回了一条消息/,
  /已成功接收文件/, /成功发送文件/, /对方已拒收/, /文件已过期/, /已过期/,
  /^\[[^\]]*\]$/
];

export function looksLikeEchoOrSystem(text) {
  const t = String(text ?? '').trim();
  if (!t) return true;
  return ECHO_OR_SYSTEM.some((re) => re.test(t));
}

const JM_ID = /\bjm\s*[._-]?\s*(\d{4,9})\b|禁漫\s*[._-]?\s*(\d{4,9})/i;

export function parseJmId(text) {
  const m = JM_ID.exec(String(text ?? ''));
  return m ? (m[1] || m[2]) : null;
}

/** 否定与取消句式（最高优先级）。 */
const CANCEL_OR_NEGATION_PATTERNS = [
  /不要再?下|别再?下|先别下|不用下|不需要下|不想下|取消下载|算了别下|停止下载|别发/
];

/** 询问 / 讨论句式（不应直接触发下载）。 */
const QUESTION_PATTERNS = [
  /[?？]\s*$/,
  /能(不能)?下(载)?吗|可以下(载)?吗|下得了吗|还能下吗|怎么下(载)?|要不要下|值得下吗/,
  /是什么|啥意思|什么意思|讲的是什么|讲了啥|好不好看|怎么样|好看吗|推荐吗|有没有毒|安全吗/
];

/** 查详情/元数据意图。 */
const INFO_PATTERNS = [
  /(查|看|了解|介绍|预览|问).{0,8}(信息|详情|简介|标签|页数|几页|多少页|几话|多少话|作者|目录)/,
  /(信息|详情|简介|标签|页数|几页|多少页|几话|多少话|目录)\s*[?？吗呢]?$/
];

/** 明确祈使下载句式。 */
const IMPERATIVE_DOWNLOAD_PATTERNS = [
  /(帮我|给我|请|快|直接|麻烦)?\s*(下载|下一下|下这本|发我|发一下|来一本|来本|打包|转成\s*(pdf|cbz|zip))/i,
  /(帮我|给我|请|快|直接|麻烦)\s*下\s*(?:一本|个|这本|一下)?\s*(?:jm|禁漫|\d)/i
];

/** 纯车牌号（可附带章节/页码/格式短语，如 "jm456993 第2话 p1-80 pdf"）。 */
function isPureIdCommand(raw) {
  const stripped = raw
    .replace(JM_ID, '')
    .replace(/第?\s*\d+(?:\s*[-~到至]\s*\d+)?\s*[话章节集]/gi, '')
    .replace(/全[话章节集]|all/gi, '')
    .replace(/p?\d*\s*[-~到至]\s*\d*\s*页?/gi, '')
    .replace(/\b(pdf|cbz|zip|raw|jmpack)\b/gi, '')
    .replace(/[@\s,，。!！:：;；/]+/g, '');
  return stripped.length === 0;
}

/**
 * 精准分类单条消息的 JM 意图（L2）。
 * @returns {{ intent: 'none'|'download'|'info'|'question', id: string|null }}
 */
export function classifyJmIntent(text) {
  const raw = String(text ?? '').trim();
  if (!raw || looksLikeEchoOrSystem(raw)) return { intent: 'none', id: null };

  // 即使不重复写车牌号，明显的取消词也作为 cancel 意图识别（供多条消息合并使用）
  const id = parseJmId(raw);
  if (!id) {
    if (CANCEL_OR_NEGATION_PATTERNS.some((re) => re.test(raw))) {
      return { intent: 'cancel', id: null };
    }
    return { intent: 'none', id: null };
  }

  // ① 否定/取消最高优先级
  if (CANCEL_OR_NEGATION_PATTERNS.some((re) => re.test(raw))) {
    return { intent: 'question', id };
  }

  // ② 查详情（无明确祈使下载动词时）
  if (INFO_PATTERNS.some((re) => re.test(raw)) && !IMPERATIVE_DOWNLOAD_PATTERNS.some((re) => re.test(raw))) {
    return { intent: 'info', id };
  }

  // ③ 纯问句 / 讨论句（如 “jm123456 能下载吗？”）绝不触发下载
  if (QUESTION_PATTERNS.some((re) => re.test(raw))) {
    return { intent: 'question', id };
  }

  // ④ 仅纯车牌号命令或明确祈使下载句才触发 download
  if (isPureIdCommand(raw) || IMPERATIVE_DOWNLOAD_PATTERNS.some((re) => re.test(raw))) {
    return { intent: 'download', id };
  }

  return { intent: 'question', id };
}

/**
 * 按顺序合并同一轮触发的多条消息：以最后一条相关意图为准，支持后续消息撤回/取消前面指令（L2）。
 */
export function classifyConversationIntent(texts) {
  let finalIntent = 'none';
  for (const t of texts || []) {
    const c = classifyJmIntent(t);
    if (c.intent === 'none') continue;
    if (c.intent === 'cancel' || c.intent === 'question') {
      finalIntent = 'question';
    } else {
      finalIntent = c.intent;
    }
  }
  return finalIntent === 'download' || finalIntent === 'info' ? finalIntent : 'none';
}

export function parseChapterSpec(spec, totalChapters = 1) {
  const max = Math.max(1, Number(totalChapters) || 1);
  if (spec === undefined || spec === null || spec === '') return [1];
  if (typeof spec === 'number' && Number.isFinite(spec)) {
    const n = Math.max(1, Math.min(max, Math.floor(spec)));
    return [n];
  }
  const s = String(spec).trim().toLowerCase();
  if (!s) return [1];
  if (/^(all|\*|全部|全话|全章|全集)$/.test(s)) {
    return Array.from({ length: max }, (_, i) => i + 1);
  }
  const set = new Set();
  const normalized = s.replace(/[第话章节集\s]/g, '').replace(/[，、;；]/g, ',').replace(/[到至~～]/g, '-');
  for (const token of normalized.split(',').filter(Boolean)) {
    const range = /^(\d+)-(\d+)$/.exec(token);
    if (range) {
      const a = Math.max(1, Math.min(max, Number(range[1])));
      const b = Math.max(1, Math.min(max, Number(range[2])));
      const [lo, hi] = a <= b ? [a, b] : [b, a];
      for (let i = lo; i <= hi; i++) set.add(i);
    } else if (/^\d+$/.test(token)) {
      const n = Math.max(1, Math.min(max, Number(token)));
      set.add(n);
    }
  }
  return set.size ? [...set].sort((a, b) => a - b) : [1];
}

/**
 * 解析页码范围表达式 → { start, end, outOfRange }（1-based 闭区间，M8 统一越界策略）。
 */
export function parsePageRange(spec, totalPages = 0) {
  const total = Math.max(0, Number(totalPages) || 0);
  if (spec === undefined || spec === null || spec === '') {
    return { start: 1, end: total || Infinity, outOfRange: total === 0 && false };
  }
  const s = String(spec).trim().toLowerCase()
    .replace(/^p/i, '')
    .replace(/[第页\s]/g, '')
    .replace(/[到至~～]/g, '-');

  const m = /^(\d*)-(\d*)$/.exec(s);
  if (m && (m[1] || m[2])) {
    const start = Math.max(1, Number(m[1]) || 1);
    const rawEnd = m[2] ? Math.max(1, Number(m[2])) : (total || Infinity);
    if (rawEnd < start) {
      return { start, end: rawEnd, outOfRange: true };
    }
    if (total > 0 && start > total) {
      return { start, end: rawEnd, outOfRange: true };
    }
    const end = total > 0 ? Math.min(total, rawEnd) : rawEnd;
    return { start, end, outOfRange: false };
  }

  if (/^\d+$/.test(s)) {
    const n = Math.max(1, Number(s));
    if (total > 0 && n > total) {
      return { start: n, end: n, outOfRange: true };
    }
    return { start: n, end: n, outOfRange: false };
  }

  throw new Error(`无法解析页码范围：${spec}（示例：1-80、81-160 或单页 5）`);
}

// 禁漫天堂（JM）移动端 API 访问层。
//
// ── 为什么不用现成的 npm 包 ────────────────────────────────────────────────
// 2026-09 实测：jmcomic-sdk 的分流密钥已过时（解不开分流表）；jmcomic-crawler
// 体积 1.6MB 且拖 sharp+jszip，面向网页端；jm_node 只发 .ts 源码不能直接用。
// 自己实现反而更短、更可控，而且避开了它们共有的一个大坑（见下）。
//
// ── 为什么走移动端 JSON API 而不是网页端 ──────────────────────────────────
// 网页端 18comic.vip 挂了 Cloudflare 交互式盾，非浏览器直接请求一律
// HTTP 403 "Just a moment..."。移动端 API 走另一套域名（分流表里的
// www.cdnhjk.net 等），直接返回 JSON，实测 200。
//
// ── 两个最容易写错的地方（现成库都在这里翻过车）──────────────────────────
// ① 分流表的密钥是 **32 字符的 hex 字符串直接当 AES key 用**（32 字节 → AES-256），
//    不是「先 md5 hex 再截前 16 字节」。写成后者会 bad decrypt。
// ② 响应体的 data 字段是密文，密钥里的时间戳**必须用发请求时那个 ts**
//    （就是 tokenparam 里逗号前那一段），用当前时间会解不开。
//
// ── 代理是必需品，不是可选项 ──────────────────────────────────────────────
// 本机 VPN 多为「系统代理」模式，而 Node 的 fetch/https **默认无视系统代理**，
// 直连会被 RST（表现为 ECONNRESET）。所以这里自带一个 HTTP CONNECT 隧道实现，
// 零依赖，不依赖 undici 的 ProxyAgent。
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import zlib from 'node:zlib';

const md5hex = (s) => crypto.createHash('md5').update(String(s), 'utf8').digest('hex');

export const UA = 'Mozilla/5.0 (Linux; Android 9; V1938CT Build/PQ3A.190705.11211812; wv) '
  + 'AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/91.0.4472.114 Safari/537.36';

/** 分流表密钥（AES-256-ECB，注意是 hex 字符串当 key）。 */
const FORK_SECRET = 'diosfjckwpqpdfjkvnqQjsik';
/** 请求头 token 的两个密钥：普通接口用 _2，/chapter_view_template 用第一个。 */
const APP_TOKEN_SECRET = '185Hcomic3PAPP7R';
const APP_TOKEN_SECRET_2 = '18comicAPPContent';

const FORK_SOURCES = [
  'https://rup4a04-c03.tos-cn-beijing.bytepluses.com.cn/newsvr-2025.txt',
  'https://rup4a04-c01.tos-ap-southeast-1.bytepluses.com/newsvr-2025.txt',
  'https://rup4a04-c02.tos-cn-hongkong.bytepluses.com/newsvr-2025.txt'
];

/**
 * 分流表拿不到时的兜底线路。
 * 后两条不在分流表里，是 2026-09 实测在「不挂 VPN」的情况下**仍能直连**的域名：
 * 分流表给的那 4 条在国内直连会被 TLS 层阻断（ECONNRESET），只有它们通。
 */
export const FALLBACK_HOSTS = [
  'www.cdnhjk.net', 'www.cdngwc.cc', 'www.cdngwc.net', 'www.cdngwc.club',
  'www.cdnhjk.club', 'www.cdnhjk.cc'
];

/** 图片 CDN 兜底列表；优先用 /setting 返回的 img_host。 */
export const FALLBACK_IMAGE_HOSTS = [
  'cdn-msp3.jmapiproxy3.cc', 'cdn-msp2.jmapiproxy3.cc', 'cdn-msp.jmapiproxy3.cc',
  'cdn-msp.jmapiproxy1.cc', 'cdn-msp.jmapiproxy2.cc', 'cdn-msp2.jmapiproxy2.cc',
  'cdn-msp.jmapinodeudzn.net'
];

/** 默认协议版本；真实值由 /setting 的 jm3_version 覆盖。 */
const DEFAULT_APP_VERSION = '2.1.8';

export class JmError extends Error {
  constructor(message, { stage = '', cause = null } = {}) {
    super(message);
    this.name = 'JmError';
    this.stage = stage;
    if (cause) this.cause = cause;
  }
}

// ── 分流表解密 ─────────────────────────────────────────────────────────────

/**
 * 解密分流表。
 * 响应体前面可能混有非 ASCII 垃圾字节，必须先剥掉再 base64 解码。
 */
export function decryptForkList(raw) {
  let t = String(raw ?? '');
  while (t.length && t.charCodeAt(0) > 127) t = t.slice(1);
  const key = Buffer.from(md5hex('' + FORK_SECRET), 'utf8');   // 32 字节 → AES-256
  const d = crypto.createDecipheriv('aes-256-ecb', key, null);
  const out = Buffer.concat([d.update(Buffer.from(t.trim(), 'base64')), d.final()]).toString('utf8');
  return JSON.parse(out);
}

/**
 * 解密接口响应体。
 * @param {string} b64  响应里的 data 字段（密文 base64）
 * @param {string|number} ts 发请求时的时间戳（tokenparam 里逗号前那段）
 */
export function decodeRespData(b64, ts, secret = APP_TOKEN_SECRET) {
  const key = Buffer.from(md5hex(`${ts}${secret}`), 'utf8');
  const d = crypto.createDecipheriv('aes-256-ecb', key, null);
  return Buffer.concat([d.update(Buffer.from(String(b64), 'base64')), d.final()]).toString('utf8');
}

// ── 传输层 ─────────────────────────────────────────────────────────────────

function sleep(ms) {
  return new Promise((r) => {
    const t = setTimeout(r, ms);
    t.unref?.();
  });
}

/**
 * 走 HTTP 代理建一条到目标主机的 CONNECT 隧道。
 * 代理不可用时抛 JmError（stage='proxy'），错误文案直接指向「开 VPN」。
 */
function connectTunnel(proxy, host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: proxy.host, port: proxy.port, method: 'CONNECT',
      path: `${host}:${port}`, timeout: timeoutMs,
      headers: { host: `${host}:${port}`, 'proxy-connection': 'keep-alive' }
    });
    req.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        return reject(new JmError(`代理拒绝了 CONNECT（HTTP ${res.statusCode}）`, { stage: 'proxy' }));
      }
      resolve(socket);
    });
    req.on('error', (e) => reject(new JmError(
      `连不上本地代理 ${proxy.host}:${proxy.port}（${e.code || e.message}）`,
      { stage: 'proxy', cause: e }
    )));
    req.on('timeout', () => { req.destroy(); reject(new JmError('代理 CONNECT 超时', { stage: 'proxy' })); });
    req.end();
  });
}

/** 直连（不走代理）。VPN 开了 TUN/全局模式时用这条更快。 */
function directRequest(url, headers, { timeoutMs, binary }) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = https.request({
      host: u.hostname, port: u.port ? Number(u.port) : 443,
      path: u.pathname + u.search, method: 'GET', servername: u.hostname,
      headers: { host: u.host, 'accept-encoding': 'gzip, deflate', ...headers },
      timeout: timeoutMs
    }, (res) => collect(res, binary, resolve));
    req.on('error', (e) => reject(new JmError(`请求失败：${e.code || e.message}`, { stage: 'net', cause: e })));
    req.on('timeout', () => { req.destroy(); reject(new JmError('请求超时', { stage: 'net' })); });
    req.end();
  });
}

function collect(res, binary, resolve) {
  const chunks = [];
  res.on('data', (c) => chunks.push(c));
  res.on('end', () => {
    let buf = Buffer.concat(chunks);
    try {
      const enc = String(res.headers['content-encoding'] || '');
      if (enc.includes('gzip')) buf = zlib.gunzipSync(buf);
      else if (enc.includes('deflate')) buf = zlib.inflateSync(buf);
    } catch { /* 解压失败就按原样返回，让上层去看内容 */ }
    resolve({
      status: res.statusCode,
      headers: res.headers,
      body: binary ? buf : buf.toString('utf8')
    });
  });
}

/**
 * 发一个 GET。默认走 CONNECT 隧道；useProxy=false 时直连。
 * 网络类错误会重试，HTTP 5xx 也重试（JM 的 CDN 偶发 502）。
 */
export async function httpGet(url, headers, {
  proxy = null, timeoutMs = 20000, binary = false, tries = 3, backoffMs = 400
} = {}) {
  let lastErr;
  for (let i = 0; i < Math.max(1, tries); i++) {
    try {
      const out = proxy
        ? await viaProxy(url, headers, { proxy, timeoutMs, binary })
        : await directRequest(url, headers, { timeoutMs, binary });
      if (out.status >= 500 && i < tries - 1) { lastErr = new JmError(`HTTP ${out.status}`, { stage: 'net' }); }
      else return out;
    } catch (e) {
      lastErr = e;
      // 代理本身连不上就没必要重试三次，直接抛
      if (e instanceof JmError && e.stage === 'proxy') throw e;
    }
    if (i < tries - 1) await sleep(backoffMs * (i + 1));
  }
  throw lastErr || new JmError('请求失败', { stage: 'net' });
}

function viaProxy(url, headers, { proxy, timeoutMs, binary }) {
  return new Promise(async (resolve, reject) => {
    let socket;
    try {
      const u = new URL(url);
      socket = await connectTunnel(proxy, u.hostname, u.port ? Number(u.port) : 443, Math.min(timeoutMs, 15000));
      const req = https.request({
        socket, agent: false, servername: u.hostname,
        path: u.pathname + u.search, method: 'GET',
        headers: { host: u.host, 'accept-encoding': 'gzip, deflate', ...headers },
        timeout: timeoutMs
      }, (res) => collect(res, binary, resolve));
      req.on('error', (e) => reject(new JmError(`请求失败：${e.code || e.message}`, { stage: 'net', cause: e })));
      req.on('timeout', () => { req.destroy(); reject(new JmError('请求超时', { stage: 'net' })); });
      req.end();
    } catch (e) {
      try { socket?.destroy(); } catch { /* 已经断了 */ }
      reject(e);
    }
  });
}

// ── 请求头 ─────────────────────────────────────────────────────────────────

/**
 * 构造带 token 的请求头。
 * @returns {{ ts: string, headers: object }}
 *   ts 必须留着 —— 解响应体密文要用它。
 */
export function appHeaders({ secret = APP_TOKEN_SECRET_2, version = DEFAULT_APP_VERSION, extra = {} } = {}) {
  const ts = String(Date.now());
  return {
    ts,
    headers: {
      'user-agent': UA,
      accept: '*/*',
      'accept-encoding': 'gzip, deflate',
      'accept-language': 'zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7',
      'x-requested-with': 'com.JMComic3.app',
      token: md5hex(ts + secret),
      tokenparam: `${ts},${version}`,
      ...extra
    }
  };
}

// ── 线路发现 ───────────────────────────────────────────────────────────────

/**
 * 自动找出可用的本地代理 —— 用户不需要手填端口。
 *
 * 顺序：Windows 注册表里的系统代理设置 → 常见端口逐个试。
 * 之所以要有这个：很多人是「系统代理」模式的 VPN（Clash 等），而 Node **完全无视**
 * 系统代理，于是"VPN 明明开着程序却连不上"成了最难查的一类问题。
 * 这里主动读注册表，就把那一步替用户做了。
 *
 * @returns {Promise<{host:string, port:number}|null>}
 */
export async function detectSystemProxy({ log = () => {}, probeTimeoutMs = 2500, extra = [] } = {}) {
  const candidates = [...extra];

  // ① 系统代理设置
  try {
    const { execSync } = await import('node:child_process');
    const out = execSync(
      'reg query "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"',
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 4000, windowsHide: true }
    );
    const enabled = /ProxyEnable\s+REG_DWORD\s+0x1/i.test(out);
    const server = /ProxyServer\s+REG_SZ\s+(.+)/i.exec(out)?.[1]?.trim() || '';
    if (server) {
      for (const part of server.split(';')) {
        // 可能是 "127.0.0.1:7890"、"http=127.0.0.1:7890;https=..."、"socks=127.0.0.1:1080"
        const m = /(?:^|=)([\w.\-]+):(\d{2,5})\s*$/.exec(part.trim());
        if (m) candidates.push({ host: m[1], port: Number(m[2]), from: 'registry' });
      }
      if (!enabled) log('系统代理已关闭（ProxyEnable=0），但仍会试一下这些端口');
    }
  } catch { /* 非 Windows 或读不到注册表，跳过 */ }

  // ② 常见端口兜底
  for (const port of [7890, 7897, 10809, 10808, 2080, 1080, 8080, 7891]) {
    candidates.push({ host: '127.0.0.1', port, from: 'common' });
  }

  const seen = new Set();
  for (const c of candidates) {
    const key = `${c.host}:${c.port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (await probeProxy(c.host, c.port, probeTimeoutMs)) {
      log(`自动探测到可用代理 ${key}（来源：${c.from === 'registry' ? '系统代理设置' : '常见端口'}）`);
      return { host: c.host, port: c.port };
    }
  }
  return null;
}

/**
 * 探测某个端口是不是能用的 HTTP 代理。
 *
 * ⚠️ 探活用的目标**必须是禁漫的域名**，不能拿 google 之类的通用站点试 ——
 * 用户的 Clash 分流规则常常是 `MATCH,DIRECT`（只有规则内的域名走节点），
 * 于是"google 直连也返回 204"，隧道看起来是通的，实际对禁漫毫无帮助。
 * 这个坑我实测踩过：拿 www.gstatic.com 探活判为可用，于是技能认为代理正常，
 * 结果所有 JM 请求都直连失败。
 *
 * @param {string} host       代理主机
 * @param {number} port       代理端口
 * @param {{ probeHost?: string, timeoutMs?: number }} [options]
 *        probeHost 默认用 www.cdnhjk.club（国内可直连，只用来验证隧道能到目标；
 *        真正判断"代理是否比直连快"由上层测速决定）
 */
export function probeProxy(host, port, { probeHost = 'www.cdnhjk.club', timeoutMs = 2500 } = {}) {
  return new Promise((resolve) => {
    const req = http.request({
      host, port, method: 'CONNECT', path: `${probeHost}:443`,
      timeout: timeoutMs, headers: { host: `${probeHost}:443` }
    });
    req.on('connect', (res, socket) => { socket.destroy(); resolve(res.statusCode === 200); });
    req.on('error', () => resolve(false));
    req.on('timeout', () => { req.destroy(); resolve(false); });
    req.end();
  });
}

/**
 * 代理 vs 直连**实测测速**，选快的那条。
 *
 * 为什么不能只看"代理能不能连"：实测（2026-09）走 Clash 7890 下载整本 16 页
 * 用时 2.5s，直连要 7.8s —— 差 3 倍。而直连有时也能通（靠兜底域名），
 * 所以"能连"不等于"该用"。选错路线就是用户感受到的"能连但是很慢"。
 *
 * @returns {Promise<{ proxy: {host,port}|null, how: string, ms: number }>}
 */
async function raceRoutes(hosts, { proxy = null, log = () => {}, timeoutMs = 8000 } = {}) {
  const sample = hosts.slice(0, 3);
  const time = async (useProxy) => {
    const t0 = Date.now();
    const results = await Promise.all(sample.map(async (h) => {
      try {
        const { headers } = appHeaders();
        const r = await httpGet(`https://${h}/promote_list?page=1`, headers, {
          proxy: useProxy, tries: 1, timeoutMs
        });
        return JSON.parse(r.body).code === 200;
      } catch { return false; }
    }));
    const okCount = results.filter(Boolean).length;
    return okCount ? { ms: Date.now() - t0, ok: okCount } : null;
  };

  const tasks = [];
  if (proxy) tasks.push(time(true).then((r) => r && { ...r, proxy }));
  tasks.push(time(null).then((r) => r && { ...r, proxy: null }));
  const settled = (await Promise.all(tasks)).filter(Boolean);
  if (!settled.length) return null;
  // 先比成功条数（覆盖面），再比耗时
  settled.sort((a, b) => (b.ok - a.ok) || (a.ms - b.ms));
  const best = settled[0];
  log(best.proxy
    ? `走代理更快/更稳（${best.ok}/${sample.length} 通，${best.ms}ms）`
    : `直连更快/更稳（${best.ok}/${sample.length} 通，${best.ms}ms）`);
  return { proxy: best.proxy, how: best.proxy ? 'proxied' : 'direct', ms: best.ms };
}

/**
 * 通用安装位置 —— 自动查找代理客户端时在这里面按可执行文件名找。
 * ⚠️ 刻意**不写任何具体用户的安装路径**（有些客户端自带的目录名不在下面列表里）。
 */
const VPN_SCAN_DIRS = [
  'C:\\Program Files', 'C:\\Program Files (x86)',
  'D:\\Program Files', 'D:\\Program Files (x86)',
  'C:\\Clash', 'D:\\Clash', 'C:\\Tools', 'D:\\Tools',
  ...(process.env.LOCALAPPDATA ? [path.join(process.env.LOCALAPPDATA, 'Programs')] : []),
  ...(process.env.USERPROFILE ? [path.join(process.env.USERPROFILE, 'Desktop'), process.env.USERPROFILE] : [])
];

/** 认得的代理/VPN 客户端可执行文件名。用不到的行删掉即可。 */
const VPN_EXE_PATTERNS = [
  /^clash for windows\.exe$/i,
  /^clash-?verge.*\.exe$/i,
  /^clash.*\.exe$/i,
  /^mihomo.*\.exe$/i,
  /^verge.*\.exe$/i,
  /^v2ray.*\.exe$/i,
  /^sing-?box.*\.exe$/i,
  /^nekoray.*\.exe$/i,
  /^nekobox.*\.exe$/i
];

/**
 * 找代理客户端的可执行文件。
 *
 * 顺序：
 *   ① 配置里填的路径（是 exe 就用；是目录就在里面找，支持解压包常见的两层结构）
 *   ② 在 VPN_SCAN_DIRS 里按 VPN_EXE_PATTERNS 逐个匹配文件名
 *
 * @param {string} configuredPath 用户在技能设置里填的目录或 exe 路径
 * @returns {string|null}
 */
export function findVpnExe(configuredPath = '') {
  const explicit = String(configuredPath || '').trim();
  if (explicit) {
    if (fs.existsSync(explicit) && explicit.toLowerCase().endsWith('.exe')) return explicit;
    // 给了目录就在里面找（含一层子目录 —— 解压包常是两层）
    if (fs.existsSync(explicit)) {
      try {
        for (const e of fs.readdirSync(explicit, { withFileTypes: true })) {
          if (e.isDirectory()) {
            const inner = path.join(explicit, e.name);
            try {
              for (const f of fs.readdirSync(inner)) {
                if (VPN_EXE_PATTERNS.some((re) => re.test(f))) return path.join(inner, f);
              }
            } catch { /* 读不了就继续 */ }
            continue;
          }
          if (VPN_EXE_PATTERNS.some((re) => re.test(e.name))) return path.join(explicit, e.name);
        }
      } catch { /* 读不了就继续按常见位置搜 */ }
    }
  }
  for (const dir of VPN_SCAN_DIRS) {
    if (!dir || !fs.existsSync(dir)) continue;
    try {
      const stack = [dir];
      let guard = 0;
      while (stack.length && guard++ < 400) {
        const cur = stack.pop();
        for (const e of fs.readdirSync(cur, { withFileTypes: true })) {
          const full = path.join(cur, e.name);
          if (e.isDirectory()) { stack.push(full); continue; }
          if (VPN_EXE_PATTERNS.some((re) => re.test(e.name))) return full;
        }
      }
    } catch { /* 权限问题跳过 */ }
  }
  return null;
}

/**
 * 从 Clash for Windows 的运行时 `data/config.yaml` 里读控制端口与 mixed-port。
 *
 * 为什么必须读文件：CFW 默认 `randomControllerPort: true`，**每次启动控制端口都变**
 * （实测两次分别是 54328、58772），所以没法写死。但它会把自己的配置写到
 * `<CFW 目录>\data\config.yaml`，里面既有 `external-controller`（含随机端口）
 * 也有 `mixed-port`。这条路比猜端口可靠得多。
 *
 * @param {string} cfwDirOrExe  CFW 的目录或 exe 路径（两者都接受）
 * @returns {{ controllerPort: number|null, mixedPort: number|null }}
 */
export function readClashRuntimeConfig(cfwDirOrExe = '') {
  const out = { controllerPort: null, mixedPort: null };
  const raw = String(cfwDirOrExe || '').trim();
  if (!raw) return out;
  const dir = raw.toLowerCase().endsWith('.exe') ? path.dirname(raw) : raw;
  const candidates = [
    path.join(dir, 'data', 'config.yaml'),
    path.join(dir, 'config.yaml')
  ];
  for (const cfg of candidates) {
    try {
      if (!fs.existsSync(cfg)) continue;
      const text = fs.readFileSync(cfg, 'utf8');
      const ctrl = /external-controller:\s*'?([\w.\-]+):(\d+)/.exec(text);
      if (ctrl) out.controllerPort = Number(ctrl[2]) || null;
      const mixed = /mixed-port:\s*(\d+)/.exec(text);
      if (mixed) out.mixedPort = Number(mixed[1]) || null;
      if (out.controllerPort || out.mixedPort) return out;
    } catch { /* 读不了就返回空 */ }
  }
  return out;
}

/** 探测 Clash 控制接口，返回 mixed-port（找不到返回 null）。 */
export async function clashMixedPort({ ports = [9090, 54328], secret = '', timeoutMs = 1500 } = {}) {
  for (const port of ports) {
    if (!port) continue;
    try {
      const body = await new Promise((resolve, reject) => {
        const req = http.request({
          host: '127.0.0.1', port, path: '/configs', method: 'GET', timeout: timeoutMs,
          headers: secret ? { authorization: `Bearer ${secret}` } : {}
        }, (res) => {
          const c = [];
          res.on('data', (d) => c.push(d));
          res.on('end', () => resolve(Buffer.concat(c).toString('utf8')));
        });
        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
        req.end();
      });
      const j = JSON.parse(body);
      const p = Number(j['mixed-port']) || Number(j.port) || Number(j['socks-port']);
      if (p) return p;
    } catch { /* 换下一个端口 */ }
  }
  return null;
}

/** 端口是否能建 TCP 连接（不要求是 HTTP 代理，只判"有没有在听"）。 */
function portOpen(port, host = '127.0.0.1', timeoutMs = 1200) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let done = false;
    const finish = (v) => { if (done) return; done = true; socket.destroy(); resolve(v); };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
    socket.once('timeout', () => finish(false));
    socket.connect(port, host);
  });
}

/**
 * 给任意 Promise 加一道超时兜底，超时返回 fallback（不抛错）。
 *
 * 为什么需要：代理探测这条链上有多个"理论上都会超时"的环节
 * （TCP connect、CONNECT 隧道、HTTP 读响应）。实际踩过：配置里填了一个
 * 没人监听的端口时，`resolveProxy` 有概率**永远不 settle**，表现是整趟下载
 * 卡在那里没有任何反应。探测是"锦上添花"的步骤，绝不该拖死主流程，
 * 所以这里给它一个硬上限。
 */
function withBudget(promise, ms, fallback) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (done) return; done = true; clearTimeout(timer); resolve(v); };
    const timer = setTimeout(() => finish(fallback), ms);
    timer.unref?.();
    Promise.resolve(promise).then(finish, () => finish(fallback));
  });
}

/**
 * 需要就启动代理客户端，然后返回可用的代理端口。
 *
 * ⚠️ 只把**本技能自己的**请求交给它，**不动系统代理开关、不改全局模式** ——
 * 所以点歌 / B站抖音搬运这些模块完全不受影响（它们自己直连）。
 *
 * 说明：这个函数名与下面的探测逻辑对 Clash 系客户端（CFW / Clash Verge / mihomo）
 * 支持最好，因为它们都有 HTTP 控制接口能问出 mixed-port。别的客户端
 * （v2rayN / sing-box）只要本地有个 HTTP 代理端口，也能被第 ③ 条兜底认出来。
 *
 * @returns {Promise<{port: number|null, started: boolean, exe: string|null, via: string}>}
 */
export async function ensureProxyClient({
  exePath = '', startArgs = [], controllerPort = 0, secret = '', log = () => {},
  waitMs = 30000, pollMs = 800, defaultMixedPort = 7890
} = {}) {
  const exe = findVpnExe(exePath);
  const runtime = readClashRuntimeConfig(exe || exePath);

  /** 汇总所有可能知道端口的地方 */
  const probeNow = async () => {
    // ① 控制接口（最权威，能直接读到 mixed-port）
    const ports = [...new Set([
      Number(controllerPort) || 0,
      runtime.controllerPort || 0,
      9090, 54328
    ].filter(Boolean))];
    const mixed = await withBudget(clashMixedPort({ ports, secret }), 5000, null);
    if (mixed) return { port: mixed, via: 'controller' };
    // ② 控制接口不通，但配置里的 mixed-port 本身在听（刚起来时控制接口可能还没就绪）
    if (runtime.mixedPort && await withBudget(portOpen(runtime.mixedPort), 2000, false)) {
      return { port: runtime.mixedPort, via: 'config-mixed-port' };
    }
    // ③ 最后兜一句：约定的默认端口在不在听
    if (await withBudget(portOpen(defaultMixedPort), 2000, false)) {
      return { port: defaultMixedPort, via: 'default-mixed-port' };
    }
    return null;
  };

  // 先看是不是已经有客户端在跑
  const already = await probeNow();
  if (already) {
    log(`检测到代理客户端已在运行，代理端口 ${already.port}（来源：${already.via}）`);
    return { port: already.port, started: false, exe, via: already.via };
  }

  if (!exe) {
    log('没找到代理客户端的可执行文件，无法自动启动（可在技能设置里填它的目录或 exe 路径）');
    return { port: null, started: false, exe: null, via: 'not-found' };
  }

  log(`代理客户端没在运行，正在启动：${exe}`);
  try {
    const { spawn } = await import('node:child_process');
    const extra = Array.isArray(startArgs) ? startArgs.map(String) : [];
    const child = spawn(exe, extra, {
      detached: true, stdio: 'ignore', windowsHide: false,
      cwd: path.dirname(exe)
    });
    child.unref();
  } catch (e) {
    log(`启动代理客户端失败：${e?.message ?? e}`);
    return { port: null, started: false, exe, via: 'spawn-failed' };
  }

  const deadline = Date.now() + waitMs;
  while (Date.now() < deadline) {
    await new Promise((r) => { const t = setTimeout(r, pollMs); t.unref?.(); });
    // Clash for Windows 每次启动都会重写 data/config.yaml（含新的随机控制端口），所以每轮重读
    const fresh = readClashRuntimeConfig(exe);
    if (fresh.controllerPort) runtime.controllerPort = fresh.controllerPort;
    if (fresh.mixedPort) runtime.mixedPort = fresh.mixedPort;
    const got = await probeNow();
    if (got) {
      log(`代理客户端已就绪，代理端口 ${got.port}（来源：${got.via}）`);
      return { port: got.port, started: true, exe, via: got.via };
    }
  }
  log(`等了 ${Math.round(waitMs / 1000)} 秒代理客户端还没就绪，放弃自动启动`);
  return { port: null, started: false, exe, via: 'timeout' };
}

/**
 * 解析出这次要用的代理，并**实测选快的那条**。
 *
 * 顺序：
 *   ① useProxy=false → 直连
 *   ② 设置里的端口探活 → 通了就用它测速
 *   ③ 不通 → 读系统代理 / 扫常见端口
 *   ④ 还是没有，且允许自动启动 → 尝试拉起 Clash
 *   ⑤ 用能用的候选做代理/直连测速，选快的
 */
export async function resolveProxy(conf = {}, { log = () => {}, hosts = [] } = {}) {
  if (conf.useProxy === false) {
    log('按设置直连（未启用代理）');
    return { proxy: null, how: 'direct' };
  }
  // 整条探测链给一个硬上限。上面每个环节都有自己的超时，但"多个环节各自超时"
  // 累起来依然可能很久；实测还出现过某个环节干脆不 settle 的情况，
  // 表现是整趟下载毫无反应。探测只是锦上添花，绝不该拖死主流程。
  const budgetMs = Math.max(5000, Number(conf.proxyProbeBudgetMs) || 25000);
  const result = await withBudget(probeChain(conf, { log, hosts }), budgetMs, null);
  if (result) return result;
  log(`代理探测超过 ${Math.round(budgetMs / 1000)} 秒，放弃探测按直连继续`);
  return { proxy: null, how: 'direct-timeout' };
}

async function probeChain(conf, { log = () => {}, hosts = [] } = {}) {
  const candidates = [];
  const cfgHost = String(conf.proxyHost || '').trim();
  const cfgPort = Number(conf.proxyPort) || 0;
  if (cfgHost && cfgPort) candidates.push({ host: cfgHost, port: cfgPort, from: 'configured' });

  // 系统代理设置 + 常见端口
  const detected = await detectSystemProxy({ log, extra: candidates });
  if (detected) candidates.push({ ...detected, from: 'detected' });

  // 逐个探活（用 JM 的目标域名探，不能用通用站点 —— 见 probeProxy 注释）
  let live = null;
  const seen = new Set();
  for (const c of candidates) {
    const key = `${c.host}:${c.port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (await probeProxy(c.host, c.port)) { live = { host: c.host, port: c.port, from: c.from }; break; }
  }

  // 都不行 → 且用户允许的话，试着把代理客户端拉起来
  if (!live && conf.autoStartVpn === true) {
    const r = await ensureProxyClient({
      exePath: conf.clashPath || '',
      controllerPort: conf.clashControllerPort || 0,
      secret: conf.clashSecret || '',
      log
    });
    if (r.port) live = { host: '127.0.0.1', port: r.port, from: r.started ? 'vpn-started' : 'vpn-running' };
  }
  if (!live && cfgHost && cfgPort) log(`设置里的代理 ${cfgHost}:${cfgPort} 连不上，也没有别的可用代理`);

  // 有代理候选就跟直连实测比一次，选快的
  if (live && hosts.length) {
    const { proxy } = live;
    const raced = await raceRoutes(hosts, { proxy, log });
    if (raced) return { proxy: raced.proxy, how: raced.proxy ? `${live.from}+faster` : 'direct-faster' };
  }
  if (live) return { proxy: { host: live.host, port: live.port }, how: live.from };

  log('没找到可用代理，按直连尝试（部分线路在国内可直连）');
  return { proxy: null, how: 'direct' };
}

/** 拉分流表拿域名列表；全部失败时返回兜底列表并附带 warn 文案。 */
export async function discoverHosts({ proxy = null, log = () => {} } = {}) {
  for (const src of FORK_SOURCES) {
    try {
      const r = await httpGet(src, { 'user-agent': UA }, { proxy, tries: 1, timeoutMs: 12000 });
      if (r.status !== 200) { log(`分流表 ${src} → HTTP ${r.status}`); continue; }
      const j = decryptForkList(r.body);
      const hosts = [...new Set([...(j.Setting || []), ...(j.Server || [])].filter(Boolean))];
      if (hosts.length) { log(`分流表解出 ${hosts.length} 条线路`); return { hosts, warn: null }; }
    } catch (e) {
      log(`分流表 ${src} 失败：${e.message}`);
    }
  }
  return { hosts: [...FALLBACK_HOSTS], warn: '分流表拉取失败，用的是内置兜底线路' };
}

/** 并发测延迟，挑最快的一条可用线路。 */
export async function pickHost(hosts, { proxy = null, log = () => {} } = {}) {
  const list = hosts?.length ? hosts : FALLBACK_HOSTS;
  const results = await Promise.all(list.map(async (host) => {
    const t0 = Date.now();
    try {
      const { headers } = appHeaders();
      const r = await httpGet(`https://${host}/promote_list?page=1`, headers, { proxy, tries: 1, timeoutMs: 10000 });
      const j = JSON.parse(r.body);
      return j.code === 200 ? { host, ms: Date.now() - t0 } : null;
    } catch { return null; }
  }));
  const live = results.filter(Boolean).sort((a, b) => a.ms - b.ms);
  if (!live.length) {
    throw new JmError('所有禁漫线路都不可用。请确认 VPN / 代理已开启。', { stage: 'proxy' });
  }
  log(`选用线路 ${live[0].host}（${live[0].ms}ms）`);
  return live[0].host;
}

// ── 业务接口 ───────────────────────────────────────────────────────────────

/**
 * 一个带会话状态的客户端。同一批次请求复用线路、版本号与图片域名。
 */
export class JmClient {
  constructor({ proxy = null, log = () => {}, timeoutMs = 20000 } = {}) {
    this.proxy = proxy;
    this.proxyHow = proxy ? 'configured' : 'direct';
    this.log = log;
    this.timeoutMs = timeoutMs;
    this.host = '';
    this.version = DEFAULT_APP_VERSION;
    this.imageHosts = [...FALLBACK_IMAGE_HOSTS];
  }

  /**
   * 建连：解析代理 → 拉分流 → 选线路 → 读 setting。
   * 线路全挂时会自动重新探测代理再试一轮（VPN 中途开关是最常见的场景）。
   */
  async init({ autoProxy = null, preDiscoveredHosts = null } = {}) {
    if (autoProxy) {
      this.proxy = autoProxy.proxy;
      this.proxyHow = autoProxy.how;
    }
    let hosts = preDiscoveredHosts;
    if (!hosts) {
      const d = await discoverHosts({ proxy: this.proxy, log: this.log });
      if (d.warn) this.log(d.warn);
      hosts = d.hosts;
    }
    // 分流表给的线路优先，但把兜底线路也一起参与测速 ——
    // 分流表里的域名在国内直连经常被 TLS 阻断，而兜底里有意料之外能通的
    const merged = [...new Set([...hosts, ...FALLBACK_HOSTS])];
    try {
      this.host = await pickHost(merged, { proxy: this.proxy, log: this.log });
    } catch (e) {
      // 一轮全挂：如果当前是直连，试着自动找代理再来一次
      if (!this.proxy) {
        this.log('所有线路直连都不通，尝试自动探测本地代理…');
        const found = await detectSystemProxy({ log: this.log });
        if (found) {
          this.proxy = found;
          this.proxyHow = 'detected-retry';
          this.host = await pickHost(merged, { proxy: this.proxy, log: this.log });
        } else {
          throw new JmError(
            '所有禁漫线路都连不上，也没探测到可用的本地代理。'
            + '这批域名需要代理才能访问（或换个时间/线路再试）。',
            { stage: 'proxy', cause: e }
          );
        }
      } else {
        // 有代理还全挂 → 换成直连再试一次（VPN 关了但代理设置还留着的情况）
        this.log('带着代理连不上，改为直连重试…');
        const directHost = await pickHost(merged, { proxy: null, log: this.log }).catch(() => null);
        if (!directHost) throw e;
        this.proxy = null;
        this.proxyHow = 'direct-retry';
        this.host = directHost;
      }
    }
    await this.loadSetting();
    return this;
  }

  async loadSetting() {
    try {
      const { ts, headers } = appHeaders();
      const r = await httpGet(`https://${this.host}/setting?app_img_shunt=1`, headers, {
        proxy: this.proxy, timeoutMs: this.timeoutMs
      });
      const j = JSON.parse(r.body);
      const data = JSON.parse(decodeRespData(j.data, ts));
      if (data.jm3_version) this.version = String(data.jm3_version);
      const host = String(data.img_host || '').replace(/^https?:\/\//, '').replace(/\/.*$/, '');
      if (host) this.imageHosts = [host, ...FALLBACK_IMAGE_HOSTS.filter((h) => h !== host)];
      this.log(`协议版本 ${this.version}，图片域名 ${this.imageHosts[0]}`);
      return data;
    } catch (e) {
      // setting 失败不该拦死主流程：用默认版本 + 兜底图片域名继续
      this.log(`setting 读取失败（用默认值继续）：${e.message}`);
      return null;
    }
  }

  /**
   * 调一个 JSON 接口。data 是密文时自动解密（密钥用本次请求的 ts）。
   * 返回 { code, data, raw }；data 解不开时为 null。
   */
  async api(path, { secret = APP_TOKEN_SECRET_2 } = {}) {
    const { ts, headers } = appHeaders({ secret, version: this.version });
    const r = await httpGet(`https://${this.host}${path}`, headers, {
      proxy: this.proxy, timeoutMs: this.timeoutMs
    });
    let envelope;
    try { envelope = JSON.parse(r.body); } catch {
      // 非 JSON（例如 /chapter_view_template 返回 HTML）→ 原样交回
      return { code: r.status, data: null, raw: r.body, html: true };
    }
    let data = envelope.data;
    if (typeof data === 'string') {
      try { data = JSON.parse(decodeRespData(data, ts)); } catch { data = null; }
    }
    return { code: envelope.code, data, raw: r.body, envelope };
  }

  /** 搜索本子；返回 { total, list }。 */
  async search(keyword, page = 1) {
    const q = encodeURIComponent(String(keyword || '').trim());
    const r = await this.api(`/search?search_query=${q}&page=${page}`);
    const d = r.data || {};
    return { total: Number(d.total) || 0, list: Array.isArray(d.content) ? d.content : [] };
  }

  /** 最新上架（用来做连通性验证 / 随机推荐）。 */
  async latest(page = 1) {
    const r = await this.api(`/latest?page=${page}`);
    return Array.isArray(r.data) ? r.data : [];
  }

  /** 本子详情：名称、作者、标签、章节列表。 */
  async album(id) {
    const r = await this.api(`/album?id=${encodeURIComponent(id)}`);
    return r.data || null;
  }

  /**
   * 章节图片文件名列表。
   * 注意 album 与 chapter 的 id 常常相同（单章本子），所以两者都接受同一个 id。
   */
  async chapter(id) {
    const r = await this.api(`/chapter?id=${encodeURIComponent(id)}`);
    const d = r.data || {};
    const images = Array.isArray(d.images) ? d.images : [];
    return {
      id: d.id ?? id,
      name: String(d.name || ''),
      series: Array.isArray(d.series) ? d.series : [],
      images: images.map((x) => (typeof x === 'string' ? x : String(x?.path || x?.url || ''))).filter(Boolean),
      raw: d
    };
  }

  /**
   * 取 scramble_id —— 决定图片要不要还原、按几段切。
   * 这个接口返回的是 HTML（不是 JSON），要正则抠。
   * 抠不到时返回 null，上层按「不还原」处理最安全（宁可原图也不要把好图切坏）。
   */
  async scrambleId(id) {
    const r = await this.api(
      `/chapter_view_template?id=${encodeURIComponent(id)}&mode=vertical&page=0&app_img_shunt=1&express=off&v=${Date.now()}`
    );
    const text = String(r.raw ?? '');
    const m = /var\s+scramble_id\s*=\s*(\d+)\s*;/.exec(text);
    return m ? m[1] : null;
  }

  /**
   * 探活图片域名，把不可用的排到后面。
   *
   * 为什么需要：`/setting` 返回的 `img_host` 是动态的（见过 jmapiproxy3.cc、
   * jmdanjonproxy.xyz、jmdanjonproxy.vip、tencent.jmdanjonproxy.xyz 等好几个）。
   * 其中一部分在国内直连时会一直挂到超时 —— 每张图都要在它身上白等一轮，
   * 一本几十页就能把工具拖到超时。所以下载前先花一次请求把顺序探好。
   *
   * 以「拿到 HTTP 响应」为准而不是「200」：域名能回 404/403 也说明它通，
   * 用不存在的路径探活不会真的下载到内容。
   */
  async probeImageHosts({ timeoutMs = 6000 } = {}) {
    const heads = {
      'user-agent': UA,
      accept: 'image/*,*/*;q=0.8',
      'x-requested-with': 'com.JMComic3.app',
      referer: `https://${this.host}`
    };
    const list = [...this.imageHosts];
    const results = await Promise.all(list.map(async (host) => {
      const t0 = Date.now();
      try {
        const r = await httpGet(`https://${host}/media/photos/0/0.webp`, heads, {
          proxy: this.proxy, tries: 1, timeoutMs
        });
        return { host, ms: Date.now() - t0, ok: r.status > 0 };
      } catch { return { host, ms: Infinity, ok: false }; }
    }));
    const live = results.filter((x) => x.ok).sort((a, b) => a.ms - b.ms);
    if (live.length) {
      const dead = results.filter((x) => !x.ok).map((x) => x.host);
      this.imageHosts = [...live.map((x) => x.host), ...dead];
      this.log(`图片域名探活：可用 ${live.map((x) => `${x.host}(${x.ms}ms)`).join('、')}`
        + (dead.length ? `；不通 ${dead.join('、')}` : ''));
    } else {
      this.log('所有图片域名探活都没回响应，仍按原顺序尝试');
    }
    return this.imageHosts;
  }

  /**
   * 下载一张图。逐个图片域名重试，全失败才抛。
   * @param {string} file 形如 00001.webp（来自 chapter.images）
   */
  async image(albumId, file) {
    const path = `/media/photos/${albumId}/${file}`;
    const headers = {
      'user-agent': UA,
      accept: 'image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8',
      'x-requested-with': 'com.JMComic3.app',
      referer: `https://${this.host}`,
      'accept-language': 'zh-CN,zh;q=0.9'
    };
    let lastErr;
    // 每个域名只给它一次机会、且超时压短：不通的域名要快速跳过，
    // 不能在它身上把整本的预算耗光（有序列表已由 probeImageHosts 排过）
    for (const host of this.imageHosts) {
      try {
        const r = await httpGet(`https://${host}${path}`, headers, {
          proxy: this.proxy, binary: true, tries: 1, timeoutMs: 15000
        });
        if (r.status === 200 && r.body.length > 200) {
          // 命中的域名提到最前，后续几十张就不用再逐个试
          if (this.imageHosts[0] !== host) {
            this.imageHosts = [host, ...this.imageHosts.filter((h) => h !== host)];
          }
          return r.body;
        }
        lastErr = new JmError(`图片域名 ${host} 返回 HTTP ${r.status}`, { stage: 'image' });
      } catch (e) { lastErr = e; }
    }
    throw lastErr || new JmError(`图片下载失败：${file}`, { stage: 'image' });
  }
}

// ── 分段还原 ───────────────────────────────────────────────────────────────

/**
 * 计算一张图被切成几段。
 * 与 JMComic-Crawler-Python 的 JmImageTool.get_num 逐行等价：
 *   aid < scramble_id            → 0（原图，不切）
 *   aid < 268850                 → 10
 *   否则 x = 10（aid < 421926）或 8，取 md5(`${aid}${filename}`) 最后一个
 *   十六进制字符的值 % x * 2 + 2
 *
 * ⚠️ 最后一位取的是**字符**的 charCode，不是把它当十六进制数解析 ——
 * 这一条写错的话段数会偏，表现为图片被切成错位的条纹。
 */
export function segmentsCount(aid, scrambleId, filename) {
  const sId = Number(scrambleId);
  const aId = Number(aid);
  if (!Number.isFinite(sId) || !Number.isFinite(aId)) return 0;
  if (aId < sId) return 0;
  if (aId < 268850) return 10;
  const x = aId >= 421926 ? 8 : 10;
  const hash = md5hex(`${aId}${filename}`);
  return (hash.charCodeAt(hash.length - 1) % x) * 2 + 2;
}

export const internals = { md5hex, FORK_SECRET, APP_TOKEN_SECRET, APP_TOKEN_SECRET_2, DEFAULT_APP_VERSION };

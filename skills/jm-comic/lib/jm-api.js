// 禁漫天堂（JM）移动端 API 访问层（v2.1 审计加固版）。
//
// 审计加固项：
// - H5：collect() 增加流式字节上限与 zlib maxOutputLength 限制，防上游压缩炸弹与 OOM
// - M3：关键重试等待 sleep() 保留事件循环引用（不 unref），取消时立即 clearTimeout 并 reject
// - M4：入口统一检查 pre-aborted 信号；resolveProxy 用组合 AbortController 真正中止探测链
// - M5：强制直连（useProxy=false）严格禁止回退探测代理；仅采集 ProxyEnable=0x1 的系统代理；
//       并发冷启动合并（inflightInit）+ 单调代际号防旧客户端覆写缓存 + 故障条件失效重选一次
// - M9：routeCache 自动淘汰过期项，避免常驻进程无限增长
// - 验收项 #3/#4：segmentsCount 剥离查询串/哈希再判 .gif；多话缺 id 显式校验拒绝

import crypto from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { promisify } from 'node:util';
import zlib from 'node:zlib';

const execFileAsync = promisify(execFile);

export const md5hex = (s) => crypto.createHash('md5').update(String(s), 'utf8').digest('hex');

export const UA =
  'Mozilla/5.0 (Linux; Android 9; V1938CT Build/PQ3A.190705.11211812; wv) '
  + 'AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/91.0.4472.114 Safari/537.36';

const FORK_SECRET = 'diosfjckwpqpdfjkvnqQjsik';
const APP_TOKEN_SECRET = '185Hcomic3PAPP7R';
const APP_TOKEN_SECRET_2 = '18comicAPPContent';

export const DEFAULT_SCRAMBLE_ID = 220980;
export const MAX_UPSTREAM_RESPONSE_BYTES = 32 * 1024 * 1024; // 32 MiB 上游单响应上限（H5）

const FORK_SOURCES = [
  'https://rup4a04-c03.tos-cn-beijing.bytepluses.com.cn/newsvr-2025.txt',
  'https://rup4a04-c01.tos-ap-southeast-1.bytepluses.com/newsvr-2025.txt',
  'https://rup4a04-c02.tos-cn-hongkong.bytepluses.com/newsvr-2025.txt'
];

export const FALLBACK_HOSTS = [
  'www.cdnhjk.net', 'www.cdngwc.cc', 'www.cdngwc.net', 'www.cdngwc.club',
  'www.cdnhjk.club', 'www.cdnhjk.cc',
  'www.cdnaspa.vip', 'www.cdnaspa.cc', 'www.cdnbea.cc', 'www.cdnbea.net'
];

export const FALLBACK_IMAGE_HOSTS = [
  'cdn-msp3.jmapiproxy3.cc', 'cdn-msp2.jmapiproxy3.cc', 'cdn-msp.jmapiproxy3.cc',
  'cdn-msp.jmapiproxy1.cc', 'cdn-msp.jmapiproxy2.cc', 'cdn-msp2.jmapiproxy2.cc',
  'cdn-msp.jmapinodeudzn.net'
];

export const COMMON_PROXY_PORTS = [7877, 7890, 7897, 10809, 10808, 7899, 2080, 1080, 8080, 7891];

export const SEARCH_SORTS = {
  mr: '最新',
  mv: '最多观看',
  mp: '最多图片',
  tf: '最多收藏'
};

const DEFAULT_APP_VERSION = '2.1.8';

export class JmError extends Error {
  constructor(message, { stage = '', cause = null, code = '', status = 0, retryable = false } = {}) {
    super(message);
    this.name = 'JmError';
    this.stage = stage;
    if (code) this.code = code;
    if (status) this.status = status;
    if (retryable) this.retryable = true;
    if (cause) this.cause = cause;
  }
}

function combineSignals(...signals) {
  const valid = signals.filter(Boolean);
  if (valid.length === 0) return null;
  if (valid.length === 1) return valid[0];
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.any === 'function') {
    return AbortSignal.any(valid);
  }
  const ac = new AbortController();
  for (const s of valid) {
    if (s.aborted) {
      ac.abort(s.reason);
      return ac.signal;
    }
    s.addEventListener('abort', () => ac.abort(s.reason), { once: true });
  }
  return ac.signal;
}

export function throwIfAborted(signal) {
  if (signal?.aborted) {
    const reason = signal.reason;
    if (reason instanceof JmError) throw reason;
    throw new JmError(
      reason instanceof Error ? reason.message : String(reason || '任务已取消'),
      { stage: 'aborted', code: 'ABORT_ERR' }
    );
  }
}

/**
 * 可取消等待；默认**不调用 unref()**，确保独立 CLI 进程不会在重试退避期提前退出（M3）。
 */
export function sleep(ms, signal = null, { unref = false } = {}) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      return reject(new JmError('任务已取消', { stage: 'aborted', code: 'ABORT_ERR' }));
    }
    const onAbort = () => {
      clearTimeout(t);
      reject(new JmError('任务已取消', { stage: 'aborted', code: 'ABORT_ERR' }));
    };
    const t = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    if (unref) t.unref?.();
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/** 创建随父信号联动并在预算到期时真正 abort 的子控制器（M4）。 */
function linkAbortController(parentSignal, timeoutMs = 0, timeoutMessage = '操作超时') {
  const ac = new AbortController();
  let timer = null;
  const onParent = () => ac.abort(parentSignal.reason || new JmError('任务已取消', { stage: 'aborted', code: 'ABORT_ERR' }));
  if (parentSignal) {
    if (parentSignal.aborted) onParent();
    else parentSignal.addEventListener('abort', onParent, { once: true });
  }
  if (timeoutMs > 0 && !ac.signal.aborted) {
    timer = setTimeout(() => {
      ac.abort(new JmError(timeoutMessage, { stage: 'timeout', code: 'TIMEOUT_ERR' }));
    }, timeoutMs);
  }
  const cleanup = () => {
    if (timer) clearTimeout(timer);
    if (parentSignal) parentSignal.removeEventListener('abort', onParent);
  };
  return { ac, cleanup };
}

// ── 分流表与响应解密 ───────────────────────────────────────────────────────

export function decryptForkList(raw) {
  let t = String(raw ?? '');
  while (t.length && t.charCodeAt(0) > 127) t = t.slice(1);
  const key = Buffer.from(md5hex(FORK_SECRET), 'utf8');
  const d = crypto.createDecipheriv('aes-256-ecb', key, null);
  const out = Buffer.concat([d.update(Buffer.from(t.trim(), 'base64')), d.final()]).toString('utf8');
  return JSON.parse(out);
}

export function decodeRespData(b64, ts, secret = APP_TOKEN_SECRET) {
  const key = Buffer.from(md5hex(`${ts}${secret}`), 'utf8');
  const d = crypto.createDecipheriv('aes-256-ecb', key, null);
  return Buffer.concat([d.update(Buffer.from(String(b64), 'base64')), d.final()]).toString('utf8');
}

// ── 传输层（上游体积预算 + zlib maxOutputLength + 真取消）──────────────────

const directAgent = new https.Agent({ keepAlive: true, maxSockets: 16 });

function normalizeProxy(proxy) {
  if (!proxy || typeof proxy !== 'object') return null;
  const host = String(proxy.host || '').trim();
  const port = Number(proxy.port);
  if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) return null;
  return { host, port };
}

function connectTunnel(proxy, host, port, timeoutMs, signal) {
  const p = normalizeProxy(proxy);
  if (!p) {
    return Promise.reject(new JmError(`无效的代理配置：${JSON.stringify(proxy)}`, { stage: 'proxy' }));
  }
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      return reject(new JmError('任务已取消', { stage: 'aborted', code: 'ABORT_ERR' }));
    }
    let settled = false;
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      fn(val);
    };
    const req = http.request({
      host: p.host,
      port: p.port,
      method: 'CONNECT',
      path: `${host}:${port}`,
      timeout: timeoutMs,
      headers: { host: `${host}:${port}`, 'proxy-connection': 'keep-alive' }
    });
    const onAbort = () => {
      req.destroy();
      finish(reject, new JmError('任务已取消', { stage: 'aborted', code: 'ABORT_ERR' }));
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    req.on('connect', (res, socket) => {
      if (settled) { socket.destroy(); return; }
      if (res.statusCode !== 200) {
        socket.destroy();
        return finish(reject, new JmError(`代理拒绝了 CONNECT（HTTP ${res.statusCode}）`, { stage: 'proxy' }));
      }
      finish(resolve, socket);
    });
    req.on('error', (e) => finish(reject, new JmError(
      `连不上本地代理 ${p.host}:${p.port}（${e.code || e.message}）`,
      { stage: 'proxy', cause: e }
    )));
    req.on('timeout', () => {
      req.destroy();
      finish(reject, new JmError(`代理 ${p.host}:${p.port} CONNECT 超时`, { stage: 'proxy' }));
    });
    req.end();
  });
}

function collect(res, binary, resolve, reject, signal, maxBytes = MAX_UPSTREAM_RESPONSE_BYTES) {
  const chunks = [];
  let totalBytes = 0;
  let settled = false;
  const finish = (fn, val) => {
    if (settled) return;
    settled = true;
    signal?.removeEventListener('abort', onAbort);
    fn(val);
  };
  const onAbort = () => {
    res.destroy();
    finish(reject, new JmError('任务已取消', { stage: 'aborted', code: 'ABORT_ERR' }));
  };
  signal?.addEventListener('abort', onAbort, { once: true });

  res.on('data', (c) => {
    if (settled) return;
    totalBytes += c.length;
    if (totalBytes > maxBytes) {
      res.destroy();
      return finish(reject, new JmError(`上游响应体超过体积上限（${maxBytes}B）`, { stage: 'net' }));
    }
    chunks.push(c);
  });
  res.on('error', (e) => finish(reject, new JmError(`读取响应失败：${e.code || e.message}`, { stage: 'net', cause: e })));
  res.on('aborted', () => finish(reject, new JmError('连接被对端提前中断', { stage: 'net' })));
  res.on('end', () => {
    if (settled) return;
    let buf = Buffer.concat(chunks);
    const enc = String(res.headers['content-encoding'] || '').toLowerCase();
    try {
      if (enc.includes('gzip')) buf = zlib.gunzipSync(buf, { maxOutputLength: maxBytes });
      else if (enc.includes('deflate')) buf = zlib.inflateSync(buf, { maxOutputLength: maxBytes });
      else if (enc.includes('br')) buf = zlib.brotliDecompressSync(buf, { maxOutputLength: maxBytes });
    } catch (e) {
      if (e?.code === 'ERR_BUFFER_TOO_LARGE' || /maxOutputLength/i.test(String(e?.message))) {
        return finish(reject, new JmError(`上游压缩响应展开体积超过上限（${maxBytes}B）`, { stage: 'net' }));
      }
      return finish(reject, new JmError(`上游压缩响应解压失败：${e?.message ?? e}`, { stage: 'net', cause: e }));
    }
    finish(resolve, {
      status: res.statusCode || 0,
      headers: res.headers,
      body: binary ? buf : buf.toString('utf8')
    });
  });
}

function directRequest(url, headers, { timeoutMs, binary, signal, maxBytes }) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      return reject(new JmError('任务已取消', { stage: 'aborted', code: 'ABORT_ERR' }));
    }
    const u = new URL(url);
    let settled = false;
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      fn(val);
    };
    const isHttp = u.protocol === 'http:';
    const req = (isHttp ? http : https).request({
      host: u.hostname,
      port: u.port ? Number(u.port) : (isHttp ? 80 : 443),
      path: u.pathname + u.search,
      method: 'GET',
      ...(isHttp ? {} : { ...(net.isIP(u.hostname) ? {} : { servername: u.hostname }), agent: directAgent }),
      headers: { host: u.host, 'accept-encoding': 'gzip, deflate', ...headers },
      timeout: timeoutMs
    }, (res) => collect(res, binary, (v) => finish(resolve, v), (e) => finish(reject, e), signal, maxBytes));

    const onAbort = () => {
      req.destroy();
      finish(reject, new JmError('任务已取消', { stage: 'aborted', code: 'ABORT_ERR' }));
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    req.on('error', (e) => finish(reject, new JmError(`请求失败：${e.code || e.message}`, { stage: 'net', cause: e })));
    req.on('timeout', () => {
      req.destroy();
      finish(reject, new JmError('请求超时', { stage: 'net' }));
    });
    req.end();
  });
}

function viaProxy(url, headers, { proxy, timeoutMs, binary, signal, maxBytes }) {
  return new Promise(async (resolve, reject) => {
    let socket;
    let settled = false;
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      fn(val);
    };
    let req = null;
    const onAbort = () => {
      try { req?.destroy(); } catch {}
      try { socket?.destroy(); } catch {}
      finish(reject, new JmError('任务已取消', { stage: 'aborted', code: 'ABORT_ERR' }));
    };
    if (signal?.aborted) {
      return reject(new JmError('任务已取消', { stage: 'aborted', code: 'ABORT_ERR' }));
    }
    signal?.addEventListener('abort', onAbort, { once: true });

    try {
      const u = new URL(url);
      socket = await connectTunnel(
        proxy,
        u.hostname,
        u.port ? Number(u.port) : 443,
        Math.min(timeoutMs, 15000),
        signal
      );
      if (settled) { socket.destroy(); return; }
      req = https.request({
        socket,
        agent: false,
        ...(net.isIP(u.hostname) ? {} : { servername: u.hostname }),
        path: u.pathname + u.search,
        method: 'GET',
        headers: { host: u.host, 'accept-encoding': 'gzip, deflate', ...headers },
        timeout: timeoutMs
      }, (res) => collect(res, binary, (v) => finish(resolve, v), (e) => finish(reject, e), signal, maxBytes));
      req.on('error', (e) => {
        try { socket?.destroy(); } catch {}
        finish(reject, new JmError(`请求失败：${e.code || e.message}`, { stage: 'net', cause: e }));
      });
      req.on('timeout', () => {
        req.destroy();
        try { socket?.destroy(); } catch {}
        finish(reject, new JmError('请求超时', { stage: 'net' }));
      });
      req.end();
    } catch (e) {
      try { socket?.destroy(); } catch {}
      finish(reject, e);
    }
  });
}

export async function httpGet(url, headers, {
  proxy = null,
  timeoutMs = 20000,
  binary = false,
  tries = 3,
  backoffMs = 400,
  signal = null,
  maxBytes = MAX_UPSTREAM_RESPONSE_BYTES,
  throwOn5xx = true
} = {}) {
  const validProxy = normalizeProxy(proxy);
  let lastErr;
  for (let i = 0; i < Math.max(1, tries); i++) {
    throwIfAborted(signal);
    try {
      const out = validProxy
        ? await viaProxy(url, headers, { proxy: validProxy, timeoutMs, binary, signal, maxBytes })
        : await directRequest(url, headers, { timeoutMs, binary, signal, maxBytes });
      if (out.status >= 500 && throwOn5xx) {
        lastErr = new JmError(`上游返回 HTTP ${out.status}`, {
          stage: 'net',
          code: `HTTP_${out.status}`,
          status: out.status,
          retryable: true
        });
      } else {
        return out;
      }
    } catch (e) {
      lastErr = e;
      if (e instanceof JmError && (e.stage === 'proxy' || e.stage === 'aborted')) throw e;
    }
    if (i < tries - 1) await sleep(backoffMs * (i + 1), signal);
  }
  throw lastErr || new JmError('请求失败', { stage: 'net', retryable: true });
}

export function appHeaders({ secret = APP_TOKEN_SECRET_2, version = DEFAULT_APP_VERSION, extra = {} } = {}) {
  const ts = String(Math.floor(Date.now() / 1000));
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

// ── 代理探测与测速（预取消校验 + 仅采纳已启用系统代理 + 组合超时中止）─────────

export function probeProxy(host, port, options = {}) {
  const opts = typeof options === 'number' ? { timeoutMs: options } : (options || {});
  const probeHost = opts.probeHost || 'www.cdnhjk.club';
  const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 2500;
  const signal = opts.signal || null;

  return new Promise((resolve) => {
    if (signal?.aborted) return resolve(false);
    let settled = false;
    const finish = (v) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      resolve(v);
    };
    const req = http.request({
      host,
      port,
      method: 'CONNECT',
      path: `${probeHost}:443`,
      timeout: timeoutMs,
      headers: { host: `${probeHost}:443` }
    });
    const onAbort = () => { req.destroy(); finish(false); };
    signal?.addEventListener('abort', onAbort, { once: true });
    req.on('connect', (res, socket) => { socket.destroy(); finish(res.statusCode === 200); });
    req.on('error', () => finish(false));
    req.on('timeout', () => { req.destroy(); finish(false); });
    req.end();
  });
}

async function readWindowsSystemProxy({ log = () => {}, signal = null } = {}) {
  if (process.platform !== 'win32') return [];
  throwIfAborted(signal);
  const found = [];
  try {
    const { stdout } = await execFileAsync(
      'reg',
      ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'],
      { encoding: 'utf8', timeout: 3500, windowsHide: true, signal: signal || undefined }
    );
    // M5：仅采纳 ProxyEnable=0x1 的已启用系统代理，忽略已关闭的残留代理配置
    const enabled = /ProxyEnable\s+REG_DWORD\s+0x1/i.test(stdout);
    if (!enabled) return [];
    const server = /ProxyServer\s+REG_SZ\s+(.+)/i.exec(stdout)?.[1]?.trim() || '';
    if (server) {
      for (const part of server.split(';')) {
        const m = /(?:^|=)([\w.-]+):(\d{2,5})\s*$/.exec(part.trim());
        if (m) found.push({ host: m[1], port: Number(m[2]), from: 'registry' });
      }
    }
  } catch (e) {
    if (signal?.aborted) throwIfAborted(signal);
    log(`读取系统代理失败（已跳过）：${e?.message ?? e}`);
  }
  return found;
}

function readEnvProxies() {
  const found = [];
  for (const key of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy']) {
    const raw = process.env[key];
    if (!raw) continue;
    try {
      const u = new URL(raw.includes('://') ? raw : `http://${raw}`);
      if (u.hostname && u.port) {
        found.push({ host: u.hostname, port: Number(u.port), from: `env:${key}` });
      }
    } catch { /* ignore */ }
  }
  return found;
}

export async function detectSystemProxy({
  log = () => {}, probeTimeoutMs = 1800, extra = [], signal = null
} = {}) {
  throwIfAborted(signal);
  const regProxies = await readWindowsSystemProxy({ log, signal });
  throwIfAborted(signal);
  const envProxies = readEnvProxies();

  const dedup = (items, seen) => {
    const out = [];
    for (const c of items) {
      const p = normalizeProxy(c);
      if (!p) continue;
      const key = `${p.host}:${p.port}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ host: p.host, port: p.port, from: c.from });
    }
    return out;
  };

  const seen = new Set();
  const priorityTier = dedup([
    ...extra.map((x) => ({ host: x.host, port: Number(x.port), from: x.from || 'configured' })),
    ...regProxies,
    ...envProxies
  ], seen);

  const probeTierFast = async (list) => {
    throwIfAborted(signal);
    if (!list.length) return null;
    const { ac, cleanup } = linkAbortController(signal);
    try {
      const winners = [];
      let resolveFirst;
      const firstReady = new Promise((r) => { resolveFirst = r; });
      const allDone = Promise.all(list.map(async (c, idx) => {
        const ok = await probeProxy(c.host, c.port, { timeoutMs: probeTimeoutMs, signal: ac.signal });
        if (ok) {
          winners.push({ ...c, idx });
          resolveFirst();
        }
      }));
      await Promise.race([
        allDone,
        firstReady.then(() => sleep(150, ac.signal).catch(() => {}))
      ]);
      ac.abort();
      await Promise.allSettled([allDone]);
      throwIfAborted(signal);
      if (!winners.length) return null;
      winners.sort((a, b) => a.idx - b.idx);
      return winners[0];
    } finally {
      cleanup();
    }
  };

  const hit1 = await probeTierFast(priorityTier);
  if (hit1) {
    log(`自动探测到可用代理 ${hit1.host}:${hit1.port}（来源：${hit1.from}）`);
    return { host: hit1.host, port: hit1.port, from: hit1.from };
  }

  const fallbackTier = dedup(
    COMMON_PROXY_PORTS.map((port) => ({ host: '127.0.0.1', port, from: 'common' })),
    seen
  );
  const hit2 = await probeTierFast(fallbackTier);
  if (hit2) {
    log(`自动探测到可用代理 ${hit2.host}:${hit2.port}（来源：${hit2.from}）`);
    return { host: hit2.host, port: hit2.port, from: hit2.from };
  }
  return null;
}

/**
 * 代理 vs 直连并发实测测速（修复 M4：入口先判预取消信号，不执行任何测试器）。
 */
export async function raceRoutes(hosts, {
  proxy = null, log = () => {}, timeoutMs = 3500, signal = null, _tester = null
} = {}) {
  throwIfAborted(signal);
  const validProxy = normalizeProxy(proxy);
  const sample = (hosts?.length ? hosts : FALLBACK_HOSTS).slice(0, 3);

  const testRoute = async (routeProxy, routeSignal) => {
    if (routeSignal?.aborted) return null;
    const t0 = Date.now();
    const results = await Promise.all(sample.map(async (h) => {
      if (routeSignal?.aborted) return false;
      try {
        if (_tester) return await _tester(h, routeProxy, routeSignal);
        const { headers } = appHeaders();
        const r = await httpGet(`https://${h}/promote_list?page=1`, headers, {
          proxy: routeProxy, tries: 1, timeoutMs, signal: routeSignal
        });
        return JSON.parse(r.body).code === 200;
      } catch {
        return false;
      }
    }));
    const okCount = results.filter(Boolean).length;
    return okCount > 0 ? { ms: Date.now() - t0, ok: okCount, proxy: routeProxy } : null;
  };

  const { ac, cleanup } = linkAbortController(signal);
  try {
    const settled = [];
    let resolveFull;
    const fullReady = new Promise((r) => { resolveFull = r; });
    const runOne = async (p) => {
      const r = await testRoute(p, ac.signal);
      if (r) {
        settled.push(r);
        if (r.ok === sample.length) resolveFull();
      }
    };
    const tasks = [];
    if (validProxy) tasks.push(runOne(validProxy));
    tasks.push(runOne(null));

    const allTasks = Promise.all(tasks);
    await Promise.race([
      allTasks,
      fullReady.then(() => sleep(500, ac.signal).catch(() => {}))
    ]);
    ac.abort();
    await Promise.allSettled([allTasks]);
    throwIfAborted(signal);

    if (!settled.length) return null;
    settled.sort((a, b) => (b.ok - a.ok) || (a.ms - b.ms));
    const best = settled[0];
    log(best.proxy
      ? `走代理更快/更稳（${best.proxy.host}:${best.proxy.port}，${best.ok}/${sample.length} 通，${best.ms}ms）`
      : `直连更快/更稳（${best.ok}/${sample.length} 通，${best.ms}ms）`);
    return { proxy: best.proxy, how: best.proxy ? 'proxied' : 'direct', ms: best.ms, ok: best.ok };
  } finally {
    cleanup();
  }
}

// ── 代理客户端发现与启动 ───────────────────────────────────────────────────

const VPN_SCAN_DIRS = [
  'C:\\Program Files\\Clash Plus',
  'C:\\Program Files', 'C:\\Program Files (x86)',
  'D:\\Program Files', 'D:\\Program Files (x86)',
  'C:\\Clash', 'D:\\Clash', 'C:\\Tools', 'D:\\Tools',
  ...(process.env.LOCALAPPDATA ? [path.join(process.env.LOCALAPPDATA, 'Programs')] : []),
  ...(process.env.USERPROFILE ? [path.join(process.env.USERPROFILE, 'Desktop'), process.env.USERPROFILE] : [])
];

const VPN_EXE_PATTERNS = [
  /^myclash\.exe$/i,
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

export function findVpnExe(configuredPath = '') {
  const explicit = String(configuredPath || '').trim();
  if (explicit) {
    if (fs.existsSync(explicit) && explicit.toLowerCase().endsWith('.exe')) return explicit;
    if (fs.existsSync(explicit)) {
      try {
        for (const e of fs.readdirSync(explicit, { withFileTypes: true })) {
          if (e.isDirectory()) {
            const inner = path.join(explicit, e.name);
            try {
              for (const f of fs.readdirSync(inner)) {
                if (VPN_EXE_PATTERNS.some((re) => re.test(f))) return path.join(inner, f);
              }
            } catch { /* skip */ }
            continue;
          }
          if (VPN_EXE_PATTERNS.some((re) => re.test(e.name))) return path.join(explicit, e.name);
        }
      } catch { /* skip */ }
    }
  }
  for (const dir of VPN_SCAN_DIRS) {
    if (!dir || !fs.existsSync(dir)) continue;
    try {
      const stack = [{ dir, depth: 0 }];
      let guard = 0;
      while (stack.length && guard++ < 400) {
        const { dir: cur, depth } = stack.pop();
        for (const e of fs.readdirSync(cur, { withFileTypes: true })) {
          const full = path.join(cur, e.name);
          if (e.isDirectory()) {
            if (depth < 2) stack.push({ dir: full, depth: depth + 1 });
            continue;
          }
          if (VPN_EXE_PATTERNS.some((re) => re.test(e.name))) return full;
        }
      }
    } catch { /* skip */ }
  }
  return null;
}

export function readClashRuntimeConfig(cfwDirOrExe = '') {
  const out = { controllerPort: null, mixedPort: null };
  const raw = String(cfwDirOrExe || '').trim();
  if (!raw) return out;
  const dir = raw.toLowerCase().endsWith('.exe') ? path.dirname(raw) : raw;
  const candidates = [path.join(dir, 'data', 'config.yaml'), path.join(dir, 'config.yaml')];
  for (const cfg of candidates) {
    try {
      if (!fs.existsSync(cfg)) continue;
      const text = fs.readFileSync(cfg, 'utf8');
      const ctrl = /external-controller:\s*'?([\w.-]+):(\d+)/.exec(text);
      if (ctrl) out.controllerPort = Number(ctrl[2]) || null;
      const mixed = /mixed-port:\s*(\d+)/.exec(text);
      if (mixed) out.mixedPort = Number(mixed[1]) || null;
      if (out.controllerPort || out.mixedPort) return out;
    } catch { /* skip */ }
  }
  return out;
}

export async function clashMixedPort({ ports = [9090, 54328], secret = '', timeoutMs = 1500, signal = null } = {}) {
  for (const port of ports) {
    if (!port || signal?.aborted) continue;
    try {
      const body = await new Promise((resolve, reject) => {
        const req = http.request({
          host: '127.0.0.1',
          port,
          path: '/configs',
          method: 'GET',
          timeout: timeoutMs,
          headers: secret ? { authorization: `Bearer ${secret}` } : {}
        }, (res) => {
          const c = [];
          res.on('data', (d) => c.push(d));
          res.on('end', () => resolve(Buffer.concat(c).toString('utf8')));
        });
        const onAbort = () => { req.destroy(); reject(new Error('aborted')); };
        signal?.addEventListener('abort', onAbort, { once: true });
        req.on('close', () => signal?.removeEventListener('abort', onAbort));
        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
        req.end();
      });
      const j = JSON.parse(body);
      const p = Number(j['mixed-port']) || Number(j.port) || Number(j['socks-port']);
      if (p) return p;
    } catch { /* next port */ }
  }
  return null;
}

function portOpen(port, host = '127.0.0.1', timeoutMs = 1200, signal = null) {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve(false);
    const socket = new net.Socket();
    let done = false;
    const finish = (v) => {
      if (done) return;
      done = true;
      signal?.removeEventListener('abort', onAbort);
      socket.destroy();
      resolve(v);
    };
    const onAbort = () => finish(false);
    signal?.addEventListener('abort', onAbort, { once: true });
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
    socket.once('timeout', () => finish(false));
    socket.connect(port, host);
  });
}

export async function ensureProxyClient({
  exePath = '', startArgs = [], controllerPort = 0, secret = '', log = () => {},
  waitMs = 30000, pollMs = 800, defaultMixedPorts = [7877, 7890, 7897], signal = null
} = {}) {
  throwIfAborted(signal);
  const exe = findVpnExe(exePath);
  const runtime = readClashRuntimeConfig(exe || exePath);

  const probeNow = async () => {
    throwIfAborted(signal);
    const ports = [...new Set([
      Number(controllerPort) || 0,
      runtime.controllerPort || 0,
      9090, 54328
    ].filter(Boolean))];
    const mixed = await clashMixedPort({ ports, secret, timeoutMs: 1500, signal });
    if (mixed) return { port: mixed, via: 'controller' };
    if (runtime.mixedPort && await portOpen(runtime.mixedPort, '127.0.0.1', 1200, signal)) {
      return { port: runtime.mixedPort, via: 'config-mixed-port' };
    }
    for (const dp of defaultMixedPorts) {
      if (await portOpen(dp, '127.0.0.1', 1200, signal)) {
        return { port: dp, via: 'default-mixed-port' };
      }
    }
    return null;
  };

  const already = await probeNow();
  if (already) {
    log(`检测到代理客户端已在运行，代理端口 ${already.port}（来源：${already.via}）`);
    return { port: already.port, started: false, exe, via: already.via };
  }

  if (!exe) {
    log('未找到代理客户端可执行文件，无法自动启动');
    return { port: null, started: false, exe: null, via: 'not-found' };
  }

  log(`代理客户端未运行，正在启动：${exe}`);
  try {
    const extra = Array.isArray(startArgs) ? startArgs.map(String) : [];
    const child = spawn(exe, extra, {
      detached: true,
      stdio: 'ignore',
      windowsHide: false,
      cwd: path.dirname(exe)
    });
    child.unref();
  } catch (e) {
    log(`启动代理客户端失败：${e?.message ?? e}`);
    return { port: null, started: false, exe, via: 'spawn-failed' };
  }

  const deadline = Date.now() + waitMs;
  while (Date.now() < deadline) {
    await sleep(pollMs, signal);
    const fresh = readClashRuntimeConfig(exe);
    if (fresh.controllerPort) runtime.controllerPort = fresh.controllerPort;
    if (fresh.mixedPort) runtime.mixedPort = fresh.mixedPort;
    const got = await probeNow();
    if (got) {
      log(`代理客户端已就绪，代理端口 ${got.port}（来源：${got.via}）`);
      return { port: got.port, started: true, exe, via: got.via };
    }
  }
  log(`等待 ${Math.round(waitMs / 1000)} 秒代理客户端仍未就绪，放弃自动启动`);
  return { port: null, started: false, exe, via: 'timeout' };
}

/**
 * 解析并测速选择最佳路线（修复 M4：用组合 AbortController 真正中止超时探测链）。
 */
export async function resolveProxy(conf = {}, { log = () => {}, hosts = [], signal = null } = {}) {
  throwIfAborted(signal);
  if (conf.useProxy === false) {
    log('按配置强制直连（useProxy=false）');
    return { proxy: null, how: 'direct', allowAutoProxy: false };
  }
  const budgetMs = Math.max(5000, Number(conf.proxyProbeBudgetMs) || 25000);
  const { ac, cleanup } = linkAbortController(signal, budgetMs, `代理探测超过 ${Math.round(budgetMs / 1000)} 秒`);
  try {
    return await probeChain(conf, { log, hosts, signal: ac.signal });
  } catch (e) {
    // 若是外部主动取消则向上透传；若是内部预算超时则按直连兜底继续
    if (signal?.aborted) throwIfAborted(signal);
    if (e instanceof JmError && e.stage === 'timeout') {
      log(`代理探测超过 ${Math.round(budgetMs / 1000)} 秒，已中止探测并按直连继续`);
      return { proxy: null, how: 'direct-timeout', allowAutoProxy: true };
    }
    throw e;
  } finally {
    cleanup();
  }
}

async function probeChain(conf, { log = () => {}, hosts = [], signal = null } = {}) {
  throwIfAborted(signal);
  const extra = [];
  const cfgHost = String(conf.proxyHost || '').trim();
  const cfgPort = Number(conf.proxyPort) || 0;
  if (cfgHost && cfgPort) extra.push({ host: cfgHost, port: cfgPort, from: 'configured' });

  let live = await detectSystemProxy({ log, extra, signal });

  if (!live && conf.autoStartVpn === true) {
    const r = await ensureProxyClient({
      exePath: conf.clashPath || '',
      controllerPort: conf.clashControllerPort || 0,
      secret: conf.clashSecret || '',
      log,
      signal
    });
    if (r.port) live = { host: '127.0.0.1', port: r.port, from: r.started ? 'vpn-started' : 'vpn-running' };
  }

  if (!live && cfgHost && cfgPort) {
    log(`配置的代理 ${cfgHost}:${cfgPort} 不可用，也未探测到其他本地代理`);
  }

  if (live && hosts.length) {
    const liveProxy = { host: live.host, port: live.port };
    const raced = await raceRoutes(hosts, { proxy: liveProxy, log, signal });
    if (raced) {
      return {
        proxy: raced.proxy,
        how: raced.proxy ? `${live.from}+faster` : 'direct-faster',
        ms: raced.ms,
        allowAutoProxy: true
      };
    }
  }
  if (live) return { proxy: { host: live.host, port: live.port }, how: live.from, allowAutoProxy: true };

  log('未发现可用本地代理，尝试直连');
  return { proxy: null, how: 'direct', allowAutoProxy: true };
}

export async function discoverHosts({ proxy = null, log = () => {}, signal = null } = {}) {
  throwIfAborted(signal);
  for (const src of FORK_SOURCES) {
    try {
      const r = await httpGet(src, { 'user-agent': UA }, { proxy, tries: 1, timeoutMs: 10000, signal });
      if (r.status !== 200) { log(`分流表 ${src} → HTTP ${r.status}`); continue; }
      const j = decryptForkList(r.body);
      const hosts = [...new Set([...(j.Setting || []), ...(j.Server || [])].filter(Boolean))];
      if (hosts.length) { log(`分流表解出 ${hosts.length} 条线路`); return { hosts, warn: null }; }
    } catch (e) {
      if (e instanceof JmError && e.stage === 'aborted') throw e;
      log(`分流表 ${src} 失败：${e.message}`);
    }
  }
  return { hosts: [...FALLBACK_HOSTS], warn: '分流表拉取失败，已切换至内置兜底线路' };
}

export async function pickHost(hosts, { proxy = null, log = () => {}, signal = null, timeoutMs = 6000 } = {}) {
  throwIfAborted(signal);
  const list = hosts?.length ? hosts : FALLBACK_HOSTS;
  const { ac, cleanup } = linkAbortController(signal);

  try {
    const live = [];
    let resolveFirst;
    const firstReady = new Promise((r) => { resolveFirst = r; });

    const allDone = Promise.all(list.map(async (host) => {
      if (ac.signal.aborted) return;
      const t0 = Date.now();
      try {
        const { headers } = appHeaders();
        const r = await httpGet(`https://${host}/promote_list?page=1`, headers, {
          proxy, tries: 1, timeoutMs, signal: ac.signal
        });
        const j = JSON.parse(r.body);
        if (j.code === 200) {
          live.push({ host, ms: Date.now() - t0 });
          resolveFirst();
        }
      } catch { /* ignore */ }
    }));

    await Promise.race([
      allDone,
      firstReady.then(() => sleep(300, ac.signal).catch(() => {}))
    ]);
    ac.abort();
    await Promise.allSettled([allDone]);
    throwIfAborted(signal);

    if (!live.length) {
      throw new JmError('所有禁漫 API 线路均不可用，请确认网络或代理状态', { stage: 'proxy' });
    }
    live.sort((a, b) => a.ms - b.ms);
    log(`选用 API 线路 ${live[0].host}（${live[0].ms}ms）`);
    return live[0].host;
  } finally {
    cleanup();
  }
}

// ── TTL 路由缓存（引用计数独立取消 + 启动时代际定序防旧结果覆写 + 故障重连，修复 R-M1/R-M3/M3）──

const routeCache = new Map();
/** @type {Map<string, { ac: AbortController, refCount: number, settled: boolean, startGen: number, promise: Promise<object> }>} */
const inflightInit = new Map();
let cacheGenCounter = 0;
let globalInvalidationGen = 0;
const keyInvalidationGen = new Map();
const DEFAULT_ROUTE_TTL_MS = 5 * 60 * 1000;
const MAX_ROUTE_CACHE_SIZE = 32;

function awaitWithSignal(promise, signal) {
  if (!signal) return promise;
  if (signal.aborted) {
    return Promise.reject(
      signal.reason instanceof JmError
        ? signal.reason
        : new JmError(signal.reason instanceof Error ? signal.reason.message : String(signal.reason || '任务已取消'), { stage: 'aborted', code: 'ABORT_ERR' })
    );
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      reject(
        signal.reason instanceof JmError
          ? signal.reason
          : new JmError(signal.reason instanceof Error ? signal.reason.message : String(signal.reason || '任务已取消'), { stage: 'aborted', code: 'ABORT_ERR' })
      );
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (v) => { signal.removeEventListener('abort', onAbort); resolve(v); },
      (e) => { signal.removeEventListener('abort', onAbort); reject(e); }
    );
  });
}

function routeCacheKey(conf = {}) {
  return JSON.stringify({
    useProxy: conf.useProxy !== false,
    proxyHost: String(conf.proxyHost || ''),
    proxyPort: Number(conf.proxyPort || 0)
  });
}

function sweepRouteCache(ttlMs = DEFAULT_ROUTE_TTL_MS) {
  const now = Date.now();
  for (const [k, v] of routeCache.entries()) {
    if (now - v.ts >= ttlMs) routeCache.delete(k);
  }
  while (routeCache.size > MAX_ROUTE_CACHE_SIZE) {
    const oldest = routeCache.keys().next().value;
    if (oldest === undefined) break;
    routeCache.delete(oldest);
  }
}

export function clearRouteCache() {
  globalInvalidationGen = ++cacheGenCounter;
  routeCache.clear();
  inflightInit.clear();
  keyInvalidationGen.clear();
}

export function invalidateRouteCache(conf = {}, expectedGen = null) {
  const key = routeCacheKey(conf);
  if (expectedGen === null) {
    const inv = ++cacheGenCounter;
    keyInvalidationGen.set(key, inv);
    inflightInit.delete(key);
    return routeCache.delete(key);
  }
  const cur = routeCache.get(key);
  if (!cur || cur.gen !== expectedGen) return false;
  keyInvalidationGen.set(key, Math.max(keyInvalidationGen.get(key) || 0, expectedGen));
  routeCache.delete(key);
  return true;
}

export function getRouteCacheSnapshot() {
  sweepRouteCache();
  const out = {};
  for (const [k, v] of routeCache.entries()) {
    out[k] = {
      gen: v.gen,
      ageMs: Date.now() - v.ts,
      host: v.host,
      proxy: v.proxy,
      proxyHow: v.proxyHow,
      version: v.version,
      imageHosts: v.imageHosts
    };
  }
  return out;
}

// ── 业务客户端 ─────────────────────────────────────────────────────────────

export class JmClient {
  constructor({
    proxy = null,
    log = () => {},
    timeoutMs = 20000,
    signal = null,
    allowAutoProxy = true,
    cacheKey = null,
    cacheGen = 0
  } = {}) {
    this.proxy = normalizeProxy(proxy);
    this.proxyHow = this.proxy ? 'configured' : 'direct';
    this.allowAutoProxy = allowAutoProxy !== false;
    this.cacheKey = cacheKey;
    this.cacheGen = cacheGen;
    this.log = log;
    this.timeoutMs = timeoutMs;
    this.signal = signal;
    this.host = '';
    this.version = DEFAULT_APP_VERSION;
    this.imageHosts = [...FALLBACK_IMAGE_HOSTS];
    this.imageHostsProbed = false;
  }

  /**
   * 工厂方法：TTL 缓存 + 独立控制器的引用计数共享初始化（R-M1）。
   * 取消任一订阅者仅退出自己，绝不中断其他订阅者；仅当最后一位订阅者离开时才取消底层探测。
   */
  static async create(conf = {}, {
    log = () => {},
    signal = null,
    forceRefresh = false,
    ttlMs = DEFAULT_ROUTE_TTL_MS,
    _discoverFn = discoverHosts
  } = {}) {
    throwIfAborted(signal);
    sweepRouteCache(ttlMs);
    const key = routeCacheKey(conf);
    const allowAutoProxy = conf.useProxy !== false;

    const buildFromEntry = (entry, cachedFlag) => {
      const client = new JmClient({
        proxy: entry.proxy,
        log,
        signal,
        allowAutoProxy: entry.allowAutoProxy,
        cacheKey: key,
        cacheGen: entry.gen
      });
      client.proxyHow = cachedFlag ? `${entry.proxyHow}(cached)` : entry.proxyHow;
      client.host = entry.host;
      client.version = entry.version;
      client.imageHosts = [...entry.imageHosts];
      client.imageHostsProbed = entry.imageHostsProbed;
      return client;
    };

    const cached = !forceRefresh ? routeCache.get(key) : null;
    if (cached && (Date.now() - cached.ts) < ttlMs) {
      const client = buildFromEntry(cached, true);
      log(`命中路由缓存：线路 ${client.host}，连接 ${client.proxyHow}`);
      return client;
    }

    let slot = !forceRefresh ? inflightInit.get(key) : null;
    let joinedExisting = Boolean(slot);

    if (!slot) {
      // M3：在启动时即分配单调代际号，确保先启动的慢初始化绝不能覆盖后启动的强制刷新或 clearRouteCache
      const startGen = ++cacheGenCounter;
      const sharedAc = new AbortController();
      const newSlot = {
        ac: sharedAc,
        refCount: 0,
        settled: false,
        startGen,
        promise: null
      };
      newSlot.promise = (async () => {
        const { hosts, warn } = await _discoverFn({ proxy: null, log, signal: sharedAc.signal });
        if (warn) log(warn);
        const route = await resolveProxy(conf, { log, hosts, signal: sharedAc.signal });
        const client = new JmClient({
          proxy: route.proxy,
          log,
          signal: sharedAc.signal,
          allowAutoProxy
        });
        await client.init({ autoProxy: route, preDiscoveredHosts: hosts });
        const entry = {
          gen: startGen,
          ts: Date.now(),
          proxy: client.proxy,
          proxyHow: client.proxyHow,
          allowAutoProxy,
          host: client.host,
          version: client.version,
          imageHosts: [...client.imageHosts],
          imageHostsProbed: false
        };
        const minValid = Math.max(globalInvalidationGen, keyInvalidationGen.get(key) || 0);
        const existing = routeCache.get(key);
        if (startGen > minValid && (!existing || startGen > existing.gen)) {
          routeCache.set(key, entry);
          sweepRouteCache(ttlMs);
        }
        return entry;
      })();
      // 链式 .finally().catch()：确保最后一位订阅者取消或初始化失败时派生 Promise 绝不产生 unhandledRejection
      newSlot.promise.finally(() => {
        newSlot.settled = true;
        if (inflightInit.get(key) === newSlot) inflightInit.delete(key);
      }).catch(() => {});
      const prevSlot = inflightInit.get(key);
      if (!prevSlot || startGen > prevSlot.startGen) {
        inflightInit.set(key, newSlot);
      }
      slot = newSlot;
    }

    slot.refCount++;
    try {
      const entry = await awaitWithSignal(slot.promise, signal);
      return buildFromEntry(entry, joinedExisting);
    } finally {
      slot.refCount--;
      if (slot.refCount <= 0 && !slot.settled) {
        slot.ac.abort(new JmError('所有等待该路线初始化的任务已取消', { stage: 'aborted', code: 'ABORT_ERR' }));
        if (inflightInit.get(key) === slot) inflightInit.delete(key);
      }
    }
  }

  /**
   * 带单次条件失效重连的调用包装器（R-M3 / M4）：
   * - 仅对明确可重试网络/代理/上游 5xx 故障失效当前代际并重选一次（不依赖错误文本正则）
   * - 业务 404/无权限/真实空内容不触发盲目重连
   * - 同代际并发失败者共享同一轮在途刷新（不传 forceRefresh 绕过 inflightInit）
   */
  static async withAutoReconnect(conf, { log = () => {}, signal = null } = {}, fn) {
    let client = await JmClient.create(conf, { log, signal });
    try {
      return await fn(client);
    } catch (e) {
      if (e instanceof JmError && (e.stage === 'aborted' || e.stage === 'input' || e.stage === 'timeout' || e.stage === 'auth' || e.stage === 'album' || e.stage === 'api')) {
        throw e;
      }
      const errCode = String(e?.code || e?.cause?.code || '');
      const isRetryableTransport = (e instanceof JmError && (e.retryable === true || e.stage === 'net' || e.stage === 'proxy'))
        || /^(ECONNRESET|ECONNREFUSED|ETIMEDOUT|EPIPE|EAI_AGAIN|ENOTFOUND|EHOSTUNREACH|ENETUNREACH)$/.test(errCode);
      if (!isRetryableTransport || !client.cacheGen) throw e;
      const invalidated = invalidateRouteCache(conf, client.cacheGen);
      if (invalidated) {
        log(`缓存路由 ${client.host}（gen=${client.cacheGen}）传输或上游异常，已失效并重新选线重试一次…`);
      } else {
        log(`缓存路由 ${client.host}（gen=${client.cacheGen}）已由其他并发任务失效，复用最新路线重试一次…`);
      }
      client = await JmClient.create(conf, { log, signal, forceRefresh: false });
      return await fn(client);
    }
  }

  async init({ autoProxy = null, preDiscoveredHosts = null, includeFallbackHosts = true } = {}) {
    throwIfAborted(this.signal);
    if (autoProxy) {
      this.proxy = normalizeProxy(autoProxy.proxy);
      this.proxyHow = autoProxy.how || (this.proxy ? 'proxied' : 'direct');
      if (autoProxy.allowAutoProxy === false) this.allowAutoProxy = false;
    }
    let hosts = preDiscoveredHosts;
    if (!hosts) {
      const d = await discoverHosts({ proxy: this.proxy, log: this.log, signal: this.signal });
      if (d.warn) this.log(d.warn);
      hosts = d.hosts;
    }
    const merged = includeFallbackHosts ? [...new Set([...hosts, ...FALLBACK_HOSTS])] : [...new Set(hosts)];
    try {
      this.host = await pickHost(merged, { proxy: this.proxy, log: this.log, signal: this.signal });
    } catch (e) {
      if (e instanceof JmError && e.stage === 'aborted') throw e;
      if (!this.proxy) {
        // M5：强制直连（allowAutoProxy === false）绝不偷偷探测本地代理
        if (!this.allowAutoProxy) {
          throw new JmError('强制直连模式下所有禁漫线路均不可达（已按设置禁止自动探测代理）', { stage: 'net', cause: e });
        }
        this.log('所有线路直连不通，尝试自动探测本地代理…');
        const found = await detectSystemProxy({ log: this.log, signal: this.signal });
        if (found) {
          this.proxy = { host: found.host, port: found.port };
          this.proxyHow = 'detected-retry';
          this.host = await pickHost(merged, { proxy: this.proxy, log: this.log, signal: this.signal });
        } else {
          throw new JmError('所有禁漫线路均不可达，且未探测到可用本地代理', { stage: 'proxy', cause: e });
        }
      } else {
        this.log('走代理线路全挂，改用直连重试…');
        const directHost = await pickHost(merged, { proxy: null, log: this.log, signal: this.signal }).catch(() => null);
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
        proxy: this.proxy, timeoutMs: this.timeoutMs, signal: this.signal
      });
      const j = JSON.parse(r.body);
      const data = JSON.parse(decodeRespData(j.data, ts));
      if (data.jm3_version) this.version = String(data.jm3_version);
      const host = String(data.img_host || '').replace(/^https?:\/\//, '').replace(/\/.*$/, '');
      if (host) this.imageHosts = [host, ...FALLBACK_IMAGE_HOSTS.filter((h) => h !== host)];
      this.log(`协议版本 ${this.version}，首选图片域名 ${this.imageHosts[0]}`);
      return data;
    } catch (e) {
      if (e instanceof JmError && e.stage === 'aborted') throw e;
      this.log(`setting 读取失败（沿用默认值）：${e.message}`);
      return null;
    }
  }

  /**
   * 分别校验传输层 HTTP 状态与业务层 JSON envelope.code（L-01）：
   * 避免 HTTP 200 掩盖响应体中的 401/403/429/503 或其他业务错误码。
   */
  _assertApiResponseOk(r, { allowHtml = false } = {}) {
    if (!r || typeof r !== 'object') return;
    const httpStatus = Number(r.httpStatus || 0);
    const bizCode = Number(r.code ?? 0);

    // 1) 传输层状态
    if (httpStatus >= 500) {
      throw new JmError(`上游线路返回 HTTP ${httpStatus}`, {
        stage: 'net',
        code: `HTTP_${httpStatus}`,
        status: httpStatus,
        retryable: true
      });
    }
    if (httpStatus === 429) {
      throw new JmError('上游线路限流（HTTP 429）', {
        stage: 'net',
        code: 'HTTP_429',
        status: 429,
        retryable: true
      });
    }
    if (httpStatus === 401 || httpStatus === 403) {
      throw new JmError(`无权限访问或为私有内容（HTTP ${httpStatus}）`, {
        stage: 'auth',
        code: `HTTP_${httpStatus}`,
        status: httpStatus,
        retryable: false
      });
    }
    if (!allowHtml && r.html && !r.data) {
      const st = httpStatus || bizCode || 502;
      throw new JmError(`上游线路返回非预期 HTML 响应（HTTP ${st}）`, {
        stage: 'net',
        code: 'UPSTREAM_HTML',
        status: st,
        retryable: true
      });
    }

    // 2) 业务层响应码（仅在明确非 0 / 非 200 时分类判定；5xx 严格限定 500..599，避免 10099 等业务码被误判）
    if (Number.isFinite(bizCode) && bizCode !== 0 && bizCode !== 200) {
      if (bizCode >= 500 && bizCode <= 599) {
        throw new JmError(`上游业务接口异常（code=${bizCode}）`, {
          stage: 'net',
          code: `API_${bizCode}`,
          status: bizCode,
          retryable: true
        });
      }
      if (bizCode === 429) {
        throw new JmError('上游业务接口限流（code=429）', {
          stage: 'net',
          code: 'API_429',
          status: 429,
          retryable: true
        });
      }
      if (bizCode === 401 || bizCode === 403) {
        throw new JmError(`无权限访问或为私有内容（code=${bizCode}）`, {
          stage: 'auth',
          code: `API_${bizCode}`,
          status: bizCode,
          retryable: false
        });
      }
      if (bizCode === 404) return;
      if (!r.data) {
        const msg = String(r.envelope?.errorMsg || r.envelope?.msg || r.message || '').trim();
        throw new JmError(
          `上游返回业务错误（code=${bizCode}${msg ? `：${msg}` : ''}）`,
          { stage: 'api', code: `API_${bizCode}`, status: bizCode, retryable: false }
        );
      }
    }
  }

  async api(apiPath, { secret = APP_TOKEN_SECRET_2, signal = null, expectJson = true } = {}) {
    const effSignal = combineSignals(this.signal, signal);
    throwIfAborted(effSignal);
    const { ts, headers } = appHeaders({ secret, version: this.version });
    const r = await httpGet(`https://${this.host}${apiPath}`, headers, {
      proxy: this.proxy, timeoutMs: this.timeoutMs, signal: effSignal
    });
    if (r.status >= 500) {
      throw new JmError(`上游线路返回 HTTP ${r.status}`, {
        stage: 'net',
        code: `HTTP_${r.status}`,
        status: r.status,
        retryable: true
      });
    }
    if (r.status === 429) {
      throw new JmError('上游线路限流（HTTP 429）', {
        stage: 'net',
        code: 'HTTP_429',
        status: 429,
        retryable: true
      });
    }
    if (r.status === 401 || r.status === 403) {
      throw new JmError(`无权限访问或为私有内容（HTTP ${r.status}）`, {
        stage: 'auth',
        code: `HTTP_${r.status}`,
        status: r.status,
        retryable: false
      });
    }
    if (r.status === 404) {
      return { code: 404, httpStatus: 404, data: null, raw: r.body, notFound: true };
    }
    let envelope;
    try {
      envelope = JSON.parse(r.body);
    } catch {
      const out = { code: r.status, httpStatus: r.status, data: null, raw: r.body, html: true };
      if (expectJson) this._assertApiResponseOk(out, { allowHtml: false });
      return out;
    }
    let data = envelope.data;
    if (typeof data === 'string') {
      try {
        data = JSON.parse(decodeRespData(data, ts, APP_TOKEN_SECRET));
      } catch {
        try {
          data = JSON.parse(decodeRespData(data, ts, APP_TOKEN_SECRET_2));
        } catch {
          data = null;
        }
      }
    }
    return { code: envelope.code, httpStatus: r.status, data, raw: r.body, envelope };
  }

  async search(keyword, pageOrOpts = 1) {
    const opts = typeof pageOrOpts === 'number' ? { page: pageOrOpts } : (pageOrOpts || {});
    const page = Math.max(1, Number(opts.page) || 1);
    const sort = Object.hasOwn(SEARCH_SORTS, opts.sort) ? opts.sort : 'mr';
    const q = encodeURIComponent(String(keyword || '').trim());
    const r = await this.api(`/search?search_query=${q}&page=${page}&o=${sort}`, { signal: opts.signal || null });
    this._assertApiResponseOk(r);
    const d = r.data || {};
    const content = Array.isArray(d.content) ? d.content : [];
    const list = content.map((item) => ({
      id: String(item.id || ''),
      name: String(item.name || '').trim(),
      author: String(item.author || '').trim(),
      category: item.category?.title || item.category_sub?.title || '',
      description: String(item.description || '').trim(),
      updateAt: item.update_at || null
    })).filter((x) => x.id);
    return {
      keyword: String(keyword || '').trim(),
      page,
      sort,
      total: Number(d.total) || list.length,
      list
    };
  }

  async latest(page = 1, { signal = null } = {}) {
    const r = await this.api(`/latest?page=${Math.max(1, Number(page) || 1)}`, { signal });
    this._assertApiResponseOk(r);
    return Array.isArray(r.data) ? r.data : [];
  }

  async album(id, { signal = null } = {}) {
    const r = await this.api(`/album?id=${encodeURIComponent(id)}`, { signal });
    this._assertApiResponseOk(r);
    if (r?.notFound || Number(r?.code) === 404) return null;
    const d = r?.data;
    if (!d || !d.name) return null;
    const rawSeries = Array.isArray(d.series) ? d.series : [];
    let series;
    if (rawSeries.length) {
      series = rawSeries.map((s, idx) => {
        const cid = String(s?.id ?? '').replace(/[^\d]/g, '');
        if (!cid) {
          throw new JmError(`本子 JM${id} 第 ${idx + 1} 话缺少有效的章节 ID`, { stage: 'album' });
        }
        return {
          index: idx + 1,
          id: cid,
          sort: String(s.sort || idx + 1),
          name: String(s.name || `第${idx + 1}话`).trim()
        };
      });
    } else {
      series = [{ index: 1, id: String(d.id || id), sort: '1', name: '' }];
    }
    const authors = Array.isArray(d.author) ? d.author : (d.author ? [String(d.author)] : []);
    const tags = Array.isArray(d.tags) ? d.tags.map(String) : [];
    return {
      ...d,
      id: String(d.id || id),
      name: String(d.name || '').trim(),
      authors,
      authorText: authors.join(' / '),
      tags,
      series,
      totalChapters: series.length,
      totalViews: Number(d.total_views) || 0,
      likes: Number(d.likes) || 0,
      description: String(d.description || '').trim()
    };
  }

  async chapter(chapterId, { signal = null } = {}) {
    const r = await this.api(`/chapter?id=${encodeURIComponent(chapterId)}`, { signal });
    this._assertApiResponseOk(r);
    const d = r?.data || {};
    const images = Array.isArray(d.images) ? d.images : [];
    return {
      id: String(d.id ?? chapterId),
      name: String(d.name || ''),
      series: Array.isArray(d.series) ? d.series : [],
      images: images.map((x) => (typeof x === 'string' ? x : String(x?.path || x?.url || ''))).filter(Boolean),
      raw: d
    };
  }

  async scrambleId(chapterId, { signal = null } = {}) {
    const effSignal = combineSignals(this.signal, signal);
    const ts = Math.floor(Date.now() / 1000);
    const query = `/chapter_view_template?id=${encodeURIComponent(chapterId)}&mode=vertical&page=0&app_img_shunt=1&express=off&v=${ts}`;
    for (const secret of [APP_TOKEN_SECRET_2, APP_TOKEN_SECRET]) {
      throwIfAborted(effSignal);
      try {
        const r = await this.api(query, { secret, signal: effSignal, expectJson: false });
        throwIfAborted(effSignal);
        const text = String(r?.raw ?? '');
        const m = /var\s+scramble_id\s*=\s*(\d+)\s*;/.exec(text);
        if (m) return Number(m[1]);
      } catch (e) {
        if (e instanceof JmError && e.stage === 'aborted') throw e;
        throwIfAborted(effSignal);
      }
    }
    return null;
  }

  async probeImageHosts({ timeoutMs = 4500, signal = null } = {}) {
    const effSignal = combineSignals(this.signal, signal);
    throwIfAborted(effSignal);
    if (this.imageHostsProbed && this.imageHosts.length) return this.imageHosts;
    const heads = {
      'user-agent': UA,
      accept: 'image/*,*/*;q=0.8',
      'x-requested-with': 'com.JMComic3.app',
      referer: `https://${this.host}`
    };
    const list = [...this.imageHosts];
    const { ac, cleanup } = linkAbortController(effSignal);

    try {
      const live = [];
      let resolveFirst;
      const firstReady = new Promise((r) => { resolveFirst = r; });

      const allDone = Promise.all(list.map(async (host) => {
        if (ac.signal.aborted) return;
        const t0 = Date.now();
        try {
          const r = await httpGet(`https://${host}/media/photos/0/0.webp`, heads, {
            proxy: this.proxy, tries: 1, timeoutMs, signal: ac.signal
          });
          if (r.status > 0) {
            live.push({ host, ms: Date.now() - t0 });
            resolveFirst();
          }
        } catch { /* ignore */ }
      }));

      await Promise.race([
        allDone,
        firstReady.then(() => sleep(400, ac.signal).catch(() => {}))
      ]);
      ac.abort();
      await Promise.allSettled([allDone]);
      throwIfAborted(effSignal);

      if (live.length) {
        live.sort((a, b) => a.ms - b.ms);
        const liveSet = new Set(live.map((x) => x.host));
        const rest = list.filter((h) => !liveSet.has(h));
        this.imageHosts = [...live.map((x) => x.host), ...rest];
        this.imageHostsProbed = true;
        this.log(`图片 CDN 探活：可用 ${live.slice(0, 3).map((x) => `${x.host}(${x.ms}ms)`).join('、')}`);
        // M5：严格按代际更新，防止过期旧客户端覆盖新缓存
        if (this.cacheKey && this.cacheGen) {
          const cached = routeCache.get(this.cacheKey);
          if (cached && cached.gen === this.cacheGen) {
            cached.imageHosts = [...this.imageHosts];
            cached.imageHostsProbed = true;
          }
        }
      } else {
        this.log('所有图片 CDN 探活无响应，按原顺序尝试');
      }
      return this.imageHosts;
    } finally {
      cleanup();
    }
  }

  async image(chapterId, file, { signal = null } = {}) {
    const effSignal = combineSignals(this.signal, signal);
    const imgPath = `/media/photos/${chapterId}/${file}`;
    const headers = {
      'user-agent': UA,
      accept: 'image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8',
      'x-requested-with': 'com.JMComic3.app',
      referer: `https://${this.host}`,
      'accept-language': 'zh-CN,zh;q=0.9'
    };
    let lastErr;
    for (const host of this.imageHosts) {
      throwIfAborted(effSignal);
      try {
        const r = await httpGet(`https://${host}${imgPath}`, headers, {
          proxy: this.proxy, binary: true, tries: 1, timeoutMs: 15000, signal: effSignal
        });
        if (r.status === 200 && Buffer.isBuffer(r.body) && r.body.length > 200) {
          if (this.imageHosts[0] !== host) {
            this.imageHosts = [host, ...this.imageHosts.filter((h) => h !== host)];
          }
          return r.body;
        }
        lastErr = new JmError(`图片域名 ${host} 返回 HTTP ${r.status}`, { stage: 'image', status: r.status });
      } catch (e) {
        if (e instanceof JmError && e.stage === 'aborted') throw e;
        lastErr = e;
      }
    }
    throw lastErr || new JmError(`图片下载失败：${file}`, { stage: 'image' });
  }
}

/** 剥离查询串和哈希后判断是否为 GIF，并计算精确段数（验收项 #3）。 */
export function isGifFilename(filename) {
  const clean = String(filename ?? '').split(/[?#]/)[0].trim();
  return /\.gif$/i.test(clean);
}

export function segmentsCount(chapterId, scrambleId, filename) {
  const clean = String(filename ?? '').split(/[?#]/)[0].trim();
  if (/\.gif$/i.test(clean)) return 0;

  const sId = Number(scrambleId);
  const cId = Number(chapterId);
  if (!Number.isFinite(sId) || !Number.isFinite(cId)) return 0;
  if (cId < sId) return 0;
  if (cId < 268850) return 10;

  const baseName = clean.replace(/^.*[\\/]/, '').replace(/\.[^.]+$/, '');
  const x = cId >= 421926 ? 8 : 10;
  const hash = md5hex(`${cId}${baseName}`);
  return (hash.charCodeAt(hash.length - 1) % x) * 2 + 2;
}

export const internals = {
  md5hex,
  FORK_SECRET,
  APP_TOKEN_SECRET,
  APP_TOKEN_SECRET_2,
  DEFAULT_APP_VERSION,
  DEFAULT_SCRAMBLE_ID,
  normalizeProxy
};

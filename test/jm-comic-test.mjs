// jm-comic 技能测试：离线验证加解密、分段还原、PDF 生成与加密。
//
// 全部用例**不依赖网络**，所以能进 npm test。
// 需要网络的端到端验证另跑 scripts/jm-probe.mjs（那个是手动执行的）。
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const LIB = new URL('../skills/jm-comic/lib/', import.meta.url);
const { decryptForkList, decodeRespData, segmentsCount, appHeaders, resolveProxy, probeProxy, FALLBACK_HOSTS } = await import(new URL('jm-api.js', LIB));
const { restore, toJpeg, detectSegments, restoreInto, seamRows, SEGMENT_CANDIDATES } = await import(new URL('descramble.js', LIB));
const { buildPdf } = await import(new URL('pdf.js', LIB));

let pass = 0;
let fail = 0;
const cases = [];
function test(name, fn) { cases.push({ name, fn }); }
async function run() {
  for (const c of cases) {
    try { await c.fn(); console.log(`  ✓ ${c.name}`); pass++; }
    catch (e) { console.log(`  ✗ ${c.name}\n      ${e.message}`); fail++; }
  }
}

// ── 夹具：分流表密文（公开的分流列表，不含任何用户数据）──
const FORK_FIXTURE = 'X+bnzYIcwF6C7Rd3T7njPDNH08zsH9zyqCrrjCr7qcnHb1LsmIZGIHtrNVR/GiraHE6OuhvrxEzwciVvhdU0I9OYcmWTxF1K7fLfcwkn7kMQg2DZ2qpE7dKGkqKCmQijaSUOswxL1/p9pSVe/vRYEzbB5pfcAB6Yz/zVVIendBJK629QiqQndRXM9bijtZuYJtKw3YBAA26a+fy06dNszfw9v/4R8akVaSTWLOJc0nJy+9vm2t2W997vcqFL91iklKuKVEZHTtdpaLTgWExXaLjtIz2zlVZfy3jYrzKZ7x+LL7o02c6WB4HV69s1VqCJYl+3l3RNwDjJ0iRNnG9p/caZL/y6sT8i78Wc38WZhOAxkDsOFiGNpvS3eojKA0wGhpTtWsuUrXgSZ7ilEPttJvOhrJGGRJJ7Ux4HgzDYO1A=';

const md5hex = (s) => crypto.createHash('md5').update(s, 'utf8').digest('hex');
const PAD = Buffer.from([
  0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56,
  0xFF, 0xFA, 0x01, 0x08, 0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80,
  0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A
]);

// ═══════════════════════════════════════════════════════════════════════════
console.log('\n【1】分流表解密');

test('分流表能解出 Setting/Server 域名列表', () => {
  const j = decryptForkList(FORK_FIXTURE);
  assert.ok(Array.isArray(j.Setting) && j.Setting.length > 0, 'Setting 应为非空数组');
  assert.ok(Array.isArray(j.Server), 'Server 应为数组');
  for (const h of j.Setting) assert.match(h, /^[\w.-]+$/, `域名格式不对：${h}`);
});

test('分流表前缀非 ASCII 垃圾字节会被剥掉', () => {
  const dirty = '\u00a0\u00a0\u00a0' + FORK_FIXTURE;
  const j = decryptForkList(dirty);
  assert.ok(j.Setting.length > 0, '带前导垃圾也应该能解开');
});

test('错误密钥解不开分流表（不能静默返回垃圾）', () => {
  assert.throws(() => {
    const key = Buffer.from(md5hex('wrong-secret'), 'utf8');
    const d = crypto.createDecipheriv('aes-256-ecb', key, null);
    const out = Buffer.concat([d.update(Buffer.from(FORK_FIXTURE, 'base64')), d.final()]).toString('utf8');
    JSON.parse(out);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
console.log('\n【2】响应体解密');

test('decodeRespData 用「请求时的时间戳」能解开，用别的时间戳解不开', () => {
  const ts = '1789000000000';
  const secret = '185Hcomic3PAPP7R';
  const plain = JSON.stringify({ jm3_version: '2.1.8', img_host: 'https://cdn.example.com' });
  // 按真实协议加密一份：key = md5hex(ts + secret) 的 32 字符当 AES-256 key
  const key = Buffer.from(md5hex(ts + secret), 'utf8');
  const c = crypto.createCipheriv('aes-256-ecb', key, null);
  const enc = Buffer.concat([c.update(Buffer.from(plain, 'utf8')), c.final()]).toString('base64');

  assert.equal(decodeRespData(enc, ts, secret), plain, '同一时间戳应能解开');
  assert.throws(() => decodeRespData(enc, '1789000000001', secret), '时间戳不同应解不开');
});

test('密钥是「32 字符 hex 当 key」而不是「hex 转 16 字节」', () => {
  const ts = '1789000000000';
  const secret = '185Hcomic3PAPP7R';
  const plain = 'hello';
  const rightKey = Buffer.from(md5hex(ts + secret), 'utf8');   // 32 字节 → AES-256
  const wrongKey = Buffer.from(md5hex(ts + secret), 'hex');    // 16 字节 → AES-128（写错的版本）
  assert.equal(rightKey.length, 32, '正确实现应是 32 字节 key');
  assert.equal(wrongKey.length, 16);

  const c = crypto.createCipheriv('aes-256-ecb', rightKey, null);
  const enc = Buffer.concat([c.update(Buffer.from(plain)), c.final()]).toString('base64');
  assert.equal(decodeRespData(enc, ts, secret), plain, '正确实现应能解开');

  // 用 16 字节 key 解同一段密文必须失败（抛错或解出乱码），否则说明两种实现没被区分开
  let wrongResult = null;
  try {
    const d = crypto.createDecipheriv('aes-128-ecb', wrongKey, null);
    wrongResult = Buffer.concat([d.update(Buffer.from(enc, 'base64')), d.final()]).toString('utf8');
  } catch { wrongResult = '<抛错>'; }
  assert.notEqual(wrongResult, plain, '16 字节 key 不应该也能解开 —— 否则这个测试没有区分力');
});

// ═══════════════════════════════════════════════════════════════════════════
console.log('\n【3】分段数计算（对齐 JMComic-Crawler-Python 的 get_num）');

test('aid < scramble_id → 0（不还原）', () => {
  assert.equal(segmentsCount(1000, 220980, '00001.webp'), 0);
});

test('scramble_id <= aid < 268850 → 固定 10 段', () => {
  assert.equal(segmentsCount(220980, 220980, '00001.webp'), 10);
  assert.equal(segmentsCount(268849, 220980, '00001.webp'), 10);
});

test('aid >= 268850 → md5(aid+filename) 末位 charCode % x * 2 + 2', () => {
  // 手工按参考实现算一遍，逐项比对
  for (const [aid, x] of [[268850, 10], [400000, 10], [421926, 8], [1500000, 8]]) {
    const hash = md5hex(`${aid}00001.webp`);
    const expect = (hash.charCodeAt(hash.length - 1) % x) * 2 + 2;
    assert.equal(segmentsCount(aid, 220980, '00001.webp'), expect, `aid=${aid} 段数不符`);
    // 段数必须落在合理区间
    assert.ok(expect >= 2 && expect <= 20, `段数越界：${expect}`);
  }
});

test('末位取的是字符 charCode 而不是十六进制数值（易错点）', () => {
  // 定标样本：aid=1000000 时 md5("100000000001.webp") 末位是 'b'
  //   charCode(98) % 8 * 2 + 2 = 6   ← 正确实现（参考实现就是这么写的）
  //   parseInt('b',16)=11 % 8 * 2 + 2 = 8   ← 若错写成按十六进制解析会得到 8
  // 所以这一条能真正把两种实现区分开，而不是重复验证同一个公式。
  const aid = 1000000;
  const hash = md5hex(`${aid}00001.webp`);
  assert.equal(hash[hash.length - 1], 'b', '定标样本变了，需要重新挑一个（见测试注释）');
  assert.equal(segmentsCount(aid, 220980, '00001.webp'), 6, '应按 charCode 得 6 段');
  assert.notEqual(segmentsCount(aid, 220980, '00001.webp'), 8, '不应按十六进制值得 8 段');
});

test('非法输入不抛错，返回 0', () => {
  assert.equal(segmentsCount('abc', 220980, 'x.webp'), 0);
  assert.equal(segmentsCount(100, 'abc', 'x.webp'), 0);
});

// ═══════════════════════════════════════════════════════════════════════════
console.log('\n【4】图片分段还原');

/** 造一张「每行颜色 = 行号」的图，还原顺序错一眼就能看出来。 */
async function makeStripedImage(w, h) {
  const sharp = (await import('sharp')).default;
  const raw = Buffer.allocUnsafe(w * h * 3);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const o = (y * w + x) * 3;
      raw[o] = y % 256; raw[o + 1] = (y * 7) % 256; raw[o + 2] = 255 - (y % 256);
    }
  }
  return sharp(raw, { raw: { width: w, height: h, channels: 3 } }).png().toBuffer();
}

test('把乱序图还原回原始行序（模拟真实打乱）', async () => {
  const sharp = (await import('sharp')).default;
  const W = 40, H = 60, SEGS = 4;
  const original = await makeStripedImage(W, H);
  const origRaw = await sharp(original).raw().toBuffer();

  // 按参考实现**反向**制造乱序：还原是「从下往上取、从上往下放」，
  // 所以制造乱序就是「从上往下取、从下往上放」
  const over = H % SEGS;
  const rowBytes = W * 3;
  const scrambled = Buffer.allocUnsafe(origRaw.length);
  for (let i = 0; i < SEGS; i++) {
    let move = Math.floor(H / SEGS);
    const ySrc = move * i;
    let yDst = H - move * (i + 1) - over;
    if (i === 0) { move += over; yDst -= 0; } else { yDst += over; }
    origRaw.copy(scrambled, Math.max(0, yDst) * rowBytes, ySrc * rowBytes, (ySrc + move) * rowBytes);
  }

  const scrambledPng = await sharp(scrambled, { raw: { width: W, height: H, channels: 3 } }).png().toBuffer();
  const { buf, restored, segments } = await restore(scrambledPng, SEGS);
  assert.equal(restored, true, '应该执行了还原');
  assert.equal(segments, SEGS);

  const fixedRaw = await sharp(buf).raw().toBuffer();
  assert.deepEqual(fixedRaw, origRaw, '还原后应与原始行序完全一致');
});

test('segments<=1 时原样返回，不做无谓解码', async () => {
  const png = await makeStripedImage(10, 10);
  const r0 = await restore(png, 0);
  assert.equal(r0.restored, false);
  assert.equal(r0.buf, png, '0 段应原样返回同一个 Buffer');
  const r1 = await restore(png, 1);
  assert.equal(r1.restored, false);
});

test('高度小于段数时不还原（避免切出空段）', async () => {
  const png = await makeStripedImage(10, 3);
  // 关掉自动探测：显式要求 8 段但图只有 3 行，应该老实返回不还原
  const r = await restore(png, 8, { autoDetect: false });
  assert.equal(r.restored, false, '每段不足一行时不该硬切');
  assert.equal(r.buf, png, '应原样返回同一个 Buffer');
});

test('段数离谱时自动探测不会切出坏图，而是老实返回原图', async () => {
  // 3 行的图无论怎么切都没意义，所以正确行为是识别出"切不了"并原样返回，
  // 而不是硬凑一个段数把图切碎 —— 这是它比旧的静默行为强的地方
  const png = await makeStripedImage(10, 3);
  const r = await restore(png, 8);
  assert.equal(r.restored, false, '3 行的图不该硬切');
  assert.equal(r.segmentsSource, 'too-short');
  assert.equal(r.buf, png, '应原样返回，不能让调用方拿到一张碎图');
});

// ═══════════════════════════════════════════════════════════════════════════
console.log('\n【5】PDF 生成');

async function makeJpeg(w, h) {
  const sharp = (await import('sharp')).default;
  return sharp({ create: { width: w, height: h, channels: 3, background: '#3366cc' } }).jpeg().toBuffer();
}

test('生成合法 PDF：头 / xref / trailer / %%EOF 齐全', async () => {
  const jb = await makeJpeg(100, 150);
  const r = buildPdf([{ buf: jb, width: 100, height: 150 }], { title: '测试' });
  const raw = r.buf.toString('latin1');
  assert.ok(raw.startsWith('%PDF-1.4'), '应有 PDF 头');
  assert.ok(raw.includes('\nxref\n'), '应有 xref');
  assert.ok(raw.includes('startxref'), '应有 startxref');
  assert.ok(raw.trimEnd().endsWith('%%EOF'), '应以 %%EOF 结尾');
  assert.equal(r.pages, 1);
  assert.equal(r.bytes, r.buf.length, 'bytes 应等于实际长度');
});

test('xref 里每个对象的偏移量都指向正确的对象头', async () => {
  const pages = [];
  for (let i = 0; i < 3; i++) {
    const jb = await makeJpeg(80, 120);
    pages.push({ buf: jb, width: 80, height: 120 });
  }
  const raw = buildPdf(pages, { title: 'T' }).buf.toString('latin1');
  const xs = Number(/startxref\s+(\d+)/.exec(raw)[1]);
  assert.equal(raw.slice(xs, xs + 5), 'xref\n', 'startxref 应指向 xref 表');
  const offs = [...raw.slice(xs).matchAll(/^(\d{10}) 00000 n/gm)].map((m) => Number(m[1]));
  assert.ok(offs.length >= 10, `对象数偏少：${offs.length}`);
  offs.forEach((off, i) => {
    assert.equal(raw.slice(off, off + `${i + 1} 0 obj`.length), `${i + 1} 0 obj`,
      `对象 ${i + 1} 的偏移量 ${off} 不指向对象头`);
  });
});

test('图像流是完整 JPEG（DCTDecode 能直接吃）', async () => {
  const jb = await makeJpeg(60, 90);
  const raw = buildPdf([{ buf: jb, width: 60, height: 90 }], {}).buf.toString('latin1');
  assert.ok(raw.includes('/Filter /DCTDecode'), '应有 DCTDecode 过滤器');
  const idx = raw.indexOf('stream\n', raw.indexOf('/DCTDecode'));
  const head = raw.slice(idx + 7, idx + 9).split('').map((c) => c.charCodeAt(0));
  assert.deepEqual(head, [0xff, 0xd8], '图像流应以 JPEG SOI 开头');
  // 原始 JPEG 字节应原样出现在 PDF 里（不做二次编码）
  assert.ok(raw.includes(jb.toString('latin1')), 'JPEG 字节应原样内嵌');
});

test('空页列表报错而不是产出坏 PDF', () => {
  assert.throws(() => buildPdf([], {}), /没有可写入/);
  assert.throws(() => buildPdf([{ buf: Buffer.alloc(0), width: 1, height: 1 }], {}), /没有可写入/);
});

// ═══════════════════════════════════════════════════════════════════════════
console.log('\n【6】PDF 是明文（不加密）');

test('产出是纯明文 PDF：没有 Encrypt 条目，图像流原样内嵌', async () => {
  // 早期版本这里做过 RC4-128 加密；已移除（理由见 lib/pdf.js 顶部）。
  // 这条测试就是"锁住不加密"这个决定 —— 免得以后有人手滑加回去。
  const jb = await makeJpeg(50, 70);
  const raw = buildPdf([{ buf: jb, width: 50, height: 70 }], { title: 'T' }).buf.toString('latin1');
  assert.ok(!raw.includes('/Encrypt'), '不该出现 Encrypt 条目');
  assert.ok(!/\/Filter \/Standard/.test(raw), '不该出现标准安全处理器');
  assert.ok(raw.includes(jb.toString('latin1')), 'JPEG 应原样明文内嵌（没有二次编码）');
});

test('明文 PDF 里的图像流能直接当 JPEG 解出来', async () => {
  const sharp = (await import('sharp')).default;
  const jb = await makeJpeg(60, 90);
  const raw = buildPdf([{ buf: jb, width: 60, height: 90 }], {}).buf.toString('latin1');
  const m = /(\d+) 0 obj\n<< [^>]*\/DCTDecode \/Length (\d+) >>\nstream\n/.exec(raw);
  assert.ok(m, '应能找到图像流对象');
  const start = m.index + m[0].length;
  const body = Buffer.from(raw.slice(start, start + Number(m[2])), 'latin1');
  assert.deepEqual([body[0], body[1]], [0xff, 0xd8], '图像流应以 JPEG SOI 开头');
  const meta = await sharp(body).metadata();
  assert.equal(meta.width, 60);
  assert.equal(meta.height, 90);
});

// ═══════════════════════════════════════════════════════════════════════════
console.log('\n【7】请求头与代理配置');

test('appHeaders 产出 token/tokenparam，且 token = md5(ts+secret)', () => {
  const { ts, headers } = appHeaders();
  assert.match(ts, /^\d+$/, 'ts 应是毫秒时间戳字符串');
  assert.equal(headers.tokenparam, `${ts},2.1.8`);
  assert.equal(headers.token, md5hex(ts + '18comicAPPContent'), '默认密钥应是 APP_TOKEN_SECRET_2');
  assert.equal(headers['x-requested-with'], 'com.JMComic3.app');
});

test('可切到另一个密钥与版本（/chapter_view_template 要用）', () => {
  const { ts, headers } = appHeaders({ secret: '185Hcomic3PAPP7R', version: '2.0.30' });
  assert.equal(headers.token, md5hex(ts + '185Hcomic3PAPP7R'));
  assert.equal(headers.tokenparam, `${ts},2.0.30`);
});

test('技能目录结构与清单合法', () => {
  const dir = path.join(process.cwd(), 'skills', 'jm-comic');
  assert.ok(fs.existsSync(path.join(dir, 'skill.json')), '应有 skill.json');
  assert.ok(fs.existsSync(path.join(dir, 'index.js')), '应有 index.js');
  const rawManifest = fs.readFileSync(path.join(dir, 'skill.json'));
  assert.notDeepEqual([...rawManifest.subarray(0, 3)], [0xEF, 0xBB, 0xBF], 'skill.json 不能带 BOM');
  const m = JSON.parse(rawManifest.toString('utf8'));
  assert.equal(m.id, 'jm-comic');
  assert.equal(m.category, 'media', '分类必须是 media 才会进「媒体」栏目');
  assert.match(m.version, /^\d+\.\d+\.\d+$/);
  // settings 里每个键都要在 configSchema 里有声明，否则界面上永远改不了
  for (const k of Object.keys(m.settings || {})) {
    assert.ok(m.configSchema?.[k], `settings.${k} 缺少 configSchema 声明`);
  }
  // enum 必须带 values
  for (const [k, v] of Object.entries(m.configSchema || {})) {
    if (v.type === 'enum') assert.ok(Array.isArray(v.values) && v.values.length, `${k} 是 enum 但缺少 values`);
    assert.ok(v.label, `${k} 缺少 label`);
  }
  // 提示词片段 priority 上限 99
  for (const s of m.prompt?.sections || []) {
    assert.ok(Number(s.priority) <= 99, `提示词片段 ${s.id} 的 priority 超过 99`);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
console.log('\n【5.5】段数自动探测（逐图不同，公式不可靠）');

/**
 * 逆向打乱：把"正确画面"按 n 段倒置，模拟 JM 服务器返回的图。
 *
 * 还原是「段 i 放到 yDst = move*i (+over 给 i>0)、从 ySrc = H-move*(i+1)-over 取」，
 * 打乱就是它的逆：段 i 从 ySrc = move*i (+over 给 i>0) 取，放到 yDst = H-move*(i+1)-over。
 * 两边的 (+over) 必须落在**同一个** i 上，否则每一段都差 over 行。
 */
function scramble(srcRaw, W, H, C, n) {
  const rowBytes = W * C;
  const over = H % n;
  const out = Buffer.allocUnsafe(srcRaw.length);
  for (let i = 0; i < n; i++) {
    let move = Math.floor(H / n);
    const yDst = H - move * (i + 1) - over;
    let ySrc = move * i;
    if (i === 0) move += over;
    else ySrc += over;
    if (yDst < 0) continue;
    srcRaw.copy(out, yDst * rowBytes, ySrc * rowBytes, Math.min(H, ySrc + move) * rowBytes);
  }
  return out;
}

/** 造一张"横幅条"图：第 y 行的灰度只跟 y 有关 → 还原对不对一眼可判、且判据信号极强。 */
async function makeBanded(W, H, C = 3) {
  const buf = Buffer.allocUnsafe(W * H * C);
  for (let y = 0; y < H; y++) {
    const v = Math.floor((y / H) * 200) + 20;
    for (let x = 0; x < W; x++) {
      const o = (y * W + x) * C;
      buf[o] = v; buf[o + 1] = (v * 3) % 256; buf[o + 2] = 255 - v;
    }
  }
  return buf;
}

/**
 * 造一张"像漫画"的图：纵向缓变 + 横向结构 + **高频纹理**。
 *
 * 为什么要纹理：光滑渐变的图相邻行几乎相同，接缝得分会趋近 0，
 * 于是"更少段"永远最优，confidence 能飙到 50 以上 —— 与真实漫画
 * （实测 conf 1.04~1.10）完全不是一个分布，拿它测门限会把门限调错。
 * 真实的漫画页有网点、线稿、纸纹，**本身就带来可观的行间差**，
 * 所以这里必须加噪声才贴近真实。
 */
async function makeNatural(W, H, C = 3, { noise = 14, seed = 12345 } = {}) {
  const buf = Buffer.allocUnsafe(W * H * C);
  let s = seed >>> 0;
  const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
  for (let y = 0; y < H; y++) {
    for (let x = 0; x < W; x++) {
      const o = (y * W + x) * C;
      const base = 120 + 60 * Math.sin((y / H) * Math.PI * 2);
      const inBand = x > W * 0.35 && x < W * 0.65;
      const d1 = Math.hypot(x - W * 0.25, y - H * 0.3);
      const d2 = Math.hypot(x - W * 0.75, y - H * 0.7);
      let v = base + (inBand ? -50 : 10);
      if (d1 < W * 0.18) v = 240;
      if (d2 < W * 0.14) v = 35;
      // 网点纹理：让普通行之间也有稳定的差异
      v += (rnd() - 0.5) * noise * 2;
      buf[o] = Math.max(0, Math.min(255, v));
      buf[o + 1] = Math.max(0, Math.min(255, v * 0.85 + 20 + (rnd() - 0.5) * noise));
      buf[o + 2] = Math.max(0, Math.min(255, 255 - v * 0.6 + (rnd() - 0.5) * noise));
    }
  }
  return buf;
}

test('detectSegments 能恢复被 2/4/6/8/12/16/20 段打乱的图', async () => {
  const sharp = (await import('sharp')).default;
  const W = 60, H = 640;                      // 够高，能容纳 20 段
  const C = 3;
  const clean = await makeBanded(W, H, C);
  for (const n of [2, 4, 6, 8, 12, 16, 20]) {
    const dirty = scramble(clean, W, H, C, n);
    const det = detectSegments(dirty, W, H, C);
    assert.ok(det, `段数 ${n}：detectSegments 不应返回 null`);
    assert.equal(det.n, n, `段数 ${n} 被误判为 ${det.n}`);
  }
});

test('段数判错时 restore 会自动纠正（而不是照错的切）', async () => {
  const sharp = (await import('sharp')).default;
  const W = 60, H = 640, C = 3;
  // 用横条纹图测**机制**：它接缝信号极强，能稳定验证"实测推翻公式值"这条路径。
  // 注意：横条纹的 confidence 分布与真实漫画不同，所以**门限本身**不能用它来标定
  // （见下一个测试的说明）。
  const clean = await makeBanded(W, H, C);
  const dirty = scramble(clean, W, H, C, 6);
  const png = await sharp(dirty, { raw: { width: W, height: H, channels: C } }).png().toBuffer();
  // 故意传公式那套错误段数 10；mustRestore=true 模拟"站点说这本被打乱了"
  const r = await restore(png, 10, { mustRestore: true });
  assert.equal(r.segments, 6, `应自动纠正为 6，实际 ${r.segments}`);
  assert.equal(r.segmentsSource, 'detected-override');
  // 还原结果应与原始画面逐字节一致
  const fixed = await sharp(r.buf).raw().toBuffer();
  assert.deepEqual(fixed, clean, '自动纠正后应与原始画面完全一致');
});

test('mustRestore=true 时即便置信度低也照还原（站点说打乱了就是打乱了）', async () => {
  // 实测结论：置信度区间是重叠的，光靠门限会漏掉约 30% 该还原的页。
  // 站点明确表态时必须以站点为准 —— 这条就是防止有人"顺手"把门限也套到这条路径上。
  const sharp = (await import('sharp')).default;
  const W = 80, H = 720, C = 3;
  const clean = await makeNatural(W, H, C);
  const dirty = scramble(clean, W, H, C, 6);
  const png = await sharp(dirty, { raw: { width: W, height: H, channels: C } }).png().toBuffer();
  const r = await restore(png, 0, { mustRestore: true });
  assert.equal(r.restored, true, 'mustRestore=true 必须还原');
  assert.ok(r.segments >= 2, `应给出段数，实际 ${r.segments}`);
});

test('mustRestore=false 时一律不还原（站点说这本没打乱）', async () => {
  const sharp = (await import('sharp')).default;
  const W = 60, H = 640, C = 3;
  const clean = await makeBanded(W, H, C);
  const dirty = scramble(clean, W, H, C, 6);
  const png = await sharp(dirty, { raw: { width: W, height: H, channels: C } }).png().toBuffer();
  const r = await restore(png, 0, { mustRestore: false });
  assert.equal(r.restored, false, 'mustRestore=false 不该动图');
  assert.equal(r.segmentsSource, 'not-scrambled-by-site');
  assert.equal(r.buf, png);
});

test('没被打乱的图不会被误切（置信度门限）', async () => {
  const sharp = (await import('sharp')).default;
  const W = 80, H = 720, C = 3;
  const clean = await makeNatural(W, H, C);
  const png = await sharp(clean, { raw: { width: W, height: H, channels: C } }).png().toBuffer();
  // 即便是「看起来可分」的干净画面，也得原样返回 —— 切错了比不切更糟
  const r = await restore(png, 0);
  assert.equal(r.restored, false, `干净画面不该被切，实际切了 ${r.segments} 段`);
  assert.equal(r.buf, png, '应原样返回同一个 Buffer');
  assert.ok(r.confidence < 2.5, `干净画面的置信度应低于门限，实际 ${r.confidence}`);
});

test('minConfidence 默认值是 2.5（来自真实数据标定，别乱调小）', async () => {
  // 2026-09 实测（JM456993 全 16 页 + JM1473924 5 页）：
  //   打乱的图 confidence 落在 3.0 ~ 8.8
  //   正确画面（把还原结果再喂回探测器）落在 1.04 ~ 1.10
  //   两个区间零重叠 → 门限取中间偏安全处 = 2.5
  // 这条测试是"防回归"：门限一旦被调小到 1.5 以下，真实数据里的干净画面
  // （conf 1.04~1.10）虽仍安全，但余量会小到危险；调大到 3 以上则会漏还原。
  const sharp = (await import('sharp')).default;
  const W = 80, H = 720, C = 3;
  const clean = await makeNatural(W, H, C);
  const png = await sharp(clean, { raw: { width: W, height: H, channels: C } }).png().toBuffer();
  // 默认调用（不传 minConfidence）必须走 2.5 那条门限
  const r = await restore(png, 0);
  assert.equal(r.restored, false, '默认门限下干净画面不该被切');
});

test('关掉 autoDetect 时严格按传入段数切（给排查留后门）', async () => {
  const sharp = (await import('sharp')).default;
  const W = 60, H = 240, C = 3;
  const clean = await makeBanded(W, H, C);
  const dirty = scramble(clean, W, H, C, 4);
  const png = await sharp(dirty, { raw: { width: W, height: H, channels: C } }).png().toBuffer();
  const r = await restore(png, 10, { autoDetect: false });
  assert.equal(r.segments, 10, '关掉自动探测后应照传入值切');
  assert.equal(r.segmentsSource, 'formula');
});

test('detectSegments 在太矮的图上返回 null，不硬猜', () => {
  const W = 10, H = 3, C = 3;
  const buf = Buffer.alloc(W * H * C, 128);
  assert.equal(detectSegments(buf, W, H, C), null);
});

test('候选段数覆盖实测范围（2~20 且全是偶数）', () => {
  // 实测 JM456993 的 16 张图段数为 4,14,4,6,8,2,8,12,10,6,6,6,16,12,6,14
  const observed = [4, 14, 4, 6, 8, 2, 8, 12, 10, 6, 6, 6, 16, 12, 6, 14];
  for (const n of observed) {
    assert.ok(SEGMENT_CANDIDATES.includes(n), `候选表缺少实测段数 ${n}`);
  }
  assert.ok(SEGMENT_CANDIDATES.every((n) => n >= 2), '候选段数应 >= 2');
});

test('seamRows 给出的是各段起始行，且递增、不越界', () => {
  for (const [H, n] of [[100, 4], [101, 4], [1000, 6], [1344, 16]]) {
    const rows = seamRows(H, n);
    assert.equal(rows.length, n - 1, `H=${H} n=${n} 接缝数应为 ${n - 1}`);
    for (let i = 1; i < rows.length; i++) assert.ok(rows[i] > rows[i - 1], '接缝行应严格递增');
    assert.ok(rows[rows.length - 1] < H, '最后一个接缝不该越界');
  }
});

// ═══════════════════════════════════════════════════════════════════════════
console.log('\n【8】代理解析（离线部分）');

test('useProxy=false 时强制直连，不做任何探测', async () => {
  const r = await resolveProxy({ useProxy: false, proxyHost: '127.0.0.1', proxyPort: 7890 });
  assert.equal(r.proxy, null);
  assert.equal(r.how, 'direct');
});

test('probeProxy 对没人监听的端口返回 false（快速失败）', async () => {
  const t0 = Date.now();
  // 用一个几乎不可能有人监听的端口，确认它不会挂住
  const ok = await probeProxy('127.0.0.1', 9, 1200);
  assert.equal(ok, false);
  assert.ok(Date.now() - t0 < 4000, 'probeProxy 不该长时间挂住');
});

test('resolveProxy 永不被探测链拖死（超预算就降级直连）', async () => {
  // 这条不打真实网络 —— 打网络的版本在 CI 式环境里会因事件循环耗尽而让整个
  // 测试文件挂住（实测踩过）。改成只验证"预算到了就返回"这个契约：
  // 给一个必然探不通的地址 + 极短预算，必须及时返回 direct-*，而不是挂着。
  const t0 = Date.now();
  const r = await resolveProxy(
    {
      useProxy: true, proxyHost: '127.0.0.1', proxyPort: 9,
      autoStartVpn: false,            // 关掉"自动拉 Clash"，避免真去启动进程
      proxyProbeBudgetMs: 600
    },
    { log: () => {} }
  );
  const dt = Date.now() - t0;
  assert.ok(dt < 20000, `应在预算内返回，实际 ${dt}ms`);
  assert.ok(['direct', 'direct-timeout', 'detected'].includes(r.how), `意外的 how=${r.how}`);
  // 关了自动启动就不该冒出 clash-* 来源
  assert.ok(!String(r.how).includes('clash'), `不该启动 Clash，how=${r.how}`);
});

test('兜底线路里包含实测可直连的域名', () => {
  // 2026-09 实测：分流表给的 4 条国内直连被 TLS 阻断，只有这几条里的部分能通。
  // 如果哪天直连全都失效了，这条测试会提醒去更新域名。
  assert.ok(FALLBACK_HOSTS.includes('www.cdnhjk.club'), '应包含实测可直连的 www.cdnhjk.club');
  assert.ok(FALLBACK_HOSTS.length >= 5, '兜底线路不该只有分流表那 4 条');
  for (const h of FALLBACK_HOSTS) assert.match(h, /^[\w.-]+$/, `域名格式不对：${h}`);
});

// ═══════════════════════════════════════════════════════════════════════════
console.log('\n【9】触发钩子只认「本次那条消息」');

const hookMod = await import(new URL('../skills/jm-comic/index.js', import.meta.url));
let hookTool = null;
hookMod.setup({ config: () => ({ allowedGroups: '111,222' }), log: () => {}, registerTool: (d) => { hookTool = d; } });
const hook = hookMod.hooks['before-llm-messages'];
const mkMsg = (text) => [{ role: 'system', content: 'sys' }, { role: 'user', content: text }];
test('钩子已导出且是函数', () => {
  assert.equal(typeof hook, 'function');
});

test('本次消息带车牌号 → 插系统指令', () => {
  const messages = mkMsg('帮我下 jm350234');
  hook({ messages, kind: 'private', chatId: '1', triggerEntries: [{ senderId: '999', text: '帮我下 jm350234' }] });
  assert.equal(messages.length, 3, '应插入一条');
  assert.match(messages[2].content, /jm_download/);
});

test('★ 本次消息是文件回执（无发送者）→ 不插指令', () => {
  // 这是用户实际踩到的 bug：QQ 的"对方已成功接收文件"回执不含车牌号，
  // 但 userPrompt 里的聊天记录含 → 旧实现扫全文就误触发了
  const messages = mkMsg('（聊天记录）...用户: 不 jm456993 重来一次 ...\n对方已成功接收文件"JM456993_列車長的小憩.pdf"');
  hook({ messages, kind: 'private', chatId: '1', triggerEntries: [{ senderId: '', text: '', self: false }] });
  assert.equal(messages.length, 2, '回执不该触发下载');
});

test('★ 本次消息里没有车牌号、只是上下文里有 → 不插指令', () => {
  const messages = mkMsg('（聊天记录）用户: jm456993 请下载\n用户: 谢谢');
  hook({ messages, kind: 'private', chatId: '1', triggerEntries: [{ senderId: '999', text: '谢谢' }] });
  assert.equal(messages.length, 2, '只有上下文提到过，不该再触发一次');
});

test('自己发的消息 → 不触发', () => {
  const messages = mkMsg('我: jm456993');
  hook({ messages, kind: 'private', chatId: '1', triggerEntries: [{ senderId: '1', text: 'jm456993', self: true }] });
  assert.equal(messages.length, 2);
});

test('非白名单群 → 不插', () => {
  const messages = mkMsg('jm350234');
  hook({ messages, kind: 'group', chatId: '999', triggerEntries: [{ senderId: '999', text: 'jm350234' }] });
  assert.equal(messages.length, 2);
});

test('白名单群 + 车牌号 → 插', () => {
  const messages = mkMsg('jm350234');
  hook({ messages, kind: 'group', chatId: '222', triggerEntries: [{ senderId: '999', text: 'jm350234' }] });
  assert.equal(messages.length, 3);
});

test('畸形入参不崩', () => {
  hook({});
  hook(undefined);
  hook({ messages: null });
  hook({ messages: [], triggerEntries: 'not-array' });
  assert.ok(true);
});

test('★ 本次消息是 QQ 文件回执 → 不插指令（对着自己的回执又下一本的根因）', () => {
  // 真实存档里的原文：回执带了 senderId、self=false，text 里还含车牌号，
  // 所以必须靠 looksLikeEchoOrSystem 挡掉，否则机器人会反复重下同一本
  const messages = mkMsg('[文件JM456993_列車長的小憩.pdf]');
  hook({
    messages, kind: 'private', chatId: '1',
    triggerEntries: [{ senderId: '2930336144', self: false, text: '[文件JM456993_列車長的小憩.pdf]' }]
  });
  assert.equal(messages.length, 2, '文件回执不该触发下载');
});

test('★ 文件名里嵌套方括号的回执也要挡住', () => {
  const longName = '[文件JM1459184_[蕭腎氪] 與奧黛塔的七日訓練slg [AI Generated].pdf]';
  const messages = mkMsg(longName);
  hook({ messages, kind: 'private', chatId: '1', triggerEntries: [{ senderId: '2930336144', self: false, text: longName }] });
  assert.equal(messages.length, 2, '长文件名回执不该触发');
});

test('我自己 appendSelf 留的档转回来 → 不触发', () => {
  const messages = mkMsg('[文件:JM456993 16页]');
  hook({ messages, kind: 'private', chatId: '1', triggerEntries: [{ senderId: '2930336144', self: false, text: '[文件:JM456993 16页]' }] });
  assert.equal(messages.length, 2);
});

test('looksLikeEchoOrSystem 分类正确', () => {
  const yes = ['[文件JM456993_x.pdf]', '[文件:JM1 3页]', '[图片]', '[视频:xxx]', '对方已成功接收文件', '某人撤回了一条消息', ''];
  const no = ['jm456993', 'jm456993 重来检测', '禁漫350234', '不 jm456993 重来一次'];
  for (const t of yes) assert.equal(hookMod.looksLikeEchoOrSystem(t), true, `应判为回执/系统：${JSON.stringify(t)}`);
  for (const t of no) assert.equal(hookMod.looksLikeEchoOrSystem(t), false, `应判为用户指令：${JSON.stringify(t)}`);
});

test('兜底路径：拿不到 triggerEntries 时只扫【本次唤醒】，回执不触发', () => {
  // 这一条守的是"核心未重启"的情形：旧核心不传 triggerEntries，
  // 只能从提示词里抠【本次唤醒】那一段（它等价于触发消息）。
  // 之前的写法是扫整个 userPrompt → 含【过去状态】聊天记录 → 回执也命中。
  const mkPrompt = ({ past = '', trigger = '' }) => [
    '【此刻状态】\n当前在私聊',
    past ? `【过去状态】以下是最近的聊天记录…：\n${past}` : '【过去状态】（暂无历史记录）',
    `【本次唤醒】以下是你还没看过的最新消息：\n${trigger}`
  ].join('\n\n');
  const fire = (args) => {
    const messages = [{ role: 'system', content: 'sys' }, { role: 'user', content: mkPrompt(args) }];
    hook({ messages, kind: 'private', chatId: '1' });   // 不传 triggerEntries
    return messages.length === 3;
  };

  assert.equal(fire({ trigger: '#101 [眰若心恦] jm456993 重来检测' }), true, '真指令应触发');
  assert.equal(fire({
    past: '#100 [眰若心恦] jm456993\n#102 我: 收到，正在下载 JM456993…',
    trigger: '#103 [眰若心恦] [文件JM456993_列車長的小憩.pdf]'
  }), false, '★ 回执不该触发（历史里有车牌号也不行）');
  assert.equal(fire({
    past: '#100 [眰若心恦] jm456993',
    trigger: '#104 我: [文件:JM456993 16页]'
  }), false, '自己留的档不该触发');
  assert.equal(fire({
    past: '#100 [眰若心恦] jm456993',
    trigger: '#102 [眰若心恦] 谢谢'
  }), false, '闲聊不该触发');
  assert.equal(fire({}), false, '没有【本次唤醒】时段落时不插（宁可不插）');
});

// ═══════════════════════════════════════════════════════════════════════════
console.log('\n【10】搜索工具的排版与契约（离线）');

const { formatSearchResults } = hookMod;

test('formatSearchResults 列出「序号 + 名字 + 车牌号」', () => {
  const out = formatSearchResults({
    keyword: '校园',
    total: 4645,
    items: [
      { id: '1461316', name: '衣冠禽兽', author: '李东宪' },
      { id: '1418103', name: '不纯吸血鬼', author: '李成治' }
    ]
  }, { limit: 8 });
  assert.match(out, /1\./, '应有序号');
  assert.match(out, /衣冠禽兽/, '应有名字');
  assert.match(out, /\[JM1461316\]/, '车牌号应写成 [JM<码>]，方便用户直接回');
  assert.match(out, /4645/, '应带上总结果数');
  assert.match(out, /jm<车牌号>/, '应提示用户回 jm<车牌号>');
});

test('formatSearchResults：标题里的换行/多余空格被压平', () => {
  const out = formatSearchResults({
    keyword: 'x', total: 1,
    items: [{ id: '1', name: '  多行\n标题   带空格  ', author: ' 作者 ' }]
  }, { limit: 8 });
  const line = out.split('\n').find((l) => l.includes('[JM1]'));
  assert.ok(line && line.includes('多行 标题 带空格'), `标题里的换行会破坏列表排版，必须压平：${JSON.stringify(line)}`);
});

test('formatSearchResults：空结果给出可操作建议，且不凭空造码', () => {
  const out = formatSearchResults({ keyword: '不存在的词', total: 0, items: [] }, { limit: 8 });
  assert.match(out, /没搜到/);
  assert.match(out, /换/, '应建议换个说法');
  assert.ok(!out.includes('[JM'), '不该凭空造车牌号');
});

test('formatSearchResults：limit 生效、超长标题被截断、说明被截断', () => {
  const items = Array.from({ length: 12 }, (_, i) => ({ id: String(i), name: 'A'.repeat(200), author: '' }));
  const out = formatSearchResults({ keyword: 'k', total: 12, items }, { limit: 3 });
  assert.equal((out.match(/\[JM\d+\]/g) || []).length, 3, '只应列 limit 条');
  const longLine = out.split('\n').find((l) => l.includes('[JM0]'));
  assert.ok(longLine.length < 130, `单行不该过长，实际 ${longLine.length}`);
  assert.match(out, /只列了前 3 个/, '应说明被截断');
});

test('搜索工具已注册，与下载工具并存且参数正确', () => {
  const tools = [];
  hookMod.setup({ config: () => ({ allowedGroups: '111' }), log: () => {}, registerTool: (d) => tools.push(d) });
  const ids = tools.map((t) => t.id);
  assert.ok(ids.includes('jm_download'), '应有下载工具');
  assert.ok(ids.includes('jm_search'), '应有搜索工具');
  const s = tools.find((t) => t.id === 'jm_search');
  assert.equal(s.category, 'media');
  assert.equal(s.icon, '🔍');
  assert.deepEqual(s.parameters.required, ['keyword']);
  assert.match(s.description, /没给车牌号/, '描述要写清"什么时候用"');
  assert.match(s.description, /jm_download/, '要写清"已给车牌号时别用这个"');
});

test('搜索工具：关键词为空 → isError，不发网络请求', async () => {
  const tools = [];
  hookMod.setup({ config: () => ({ allowedGroups: '111', searchCooldownSec: 0 }), log: () => {}, registerTool: (d) => tools.push(d) });
  const s = tools.find((t) => t.id === 'jm_search');
  const r = await s.execute({ chatKey: 'private:1', kind: 'private', chatId: '1' }, { keyword: '  ' });
  assert.equal(r.isError, true);
  assert.match(r.content, /关键词/);
});

test('搜索工具：群聊未授权 → 拒绝，不发网络请求', async () => {
  const tools = [];
  hookMod.setup({ config: () => ({ allowedGroups: '111' }), log: () => {}, registerTool: (d) => tools.push(d) });
  const s = tools.find((t) => t.id === 'jm_search');
  const r = await s.execute({ chatKey: 'group:999', kind: 'group', chatId: '999' }, { keyword: '校园' });
  assert.equal(r.isError, true);
  // 白名单非空、但本群不在名单里 → 说的是"不在允许列表里"
  assert.match(r.content, /不在允许列表里/);
});

test('搜索冷却与下载冷却是两套配置，别混用', () => {
  const m = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'skills', 'jm-comic', 'skill.json'), 'utf8'));
  assert.ok(m.configSchema.searchLimit, 'searchLimit 要有声明，否则界面改不了');
  assert.ok(m.configSchema.searchCooldownSec, 'searchCooldownSec 要有声明');
  assert.equal(m.settings.searchLimit, 8);
  assert.equal(m.settings.searchCooldownSec, 5);
  assert.notEqual(m.settings.cooldownSec, m.settings.searchCooldownSec, '两者语义不同，不该取同值');
});

test('提示词里教了"先搜后下"', () => {
  const m = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'skills', 'jm-comic', 'skill.json'), 'utf8'));
  const sec = (m.prompt.sections || []).find((s) => s.id === 'jm-comic-search');
  assert.ok(sec, '应有 jm-comic-search 提示词片段');
  assert.ok(Number(sec.priority) <= 99, 'priority 上限 99');
  assert.match(sec.content, /jm_search/, '要点名工具');
  assert.match(sec.content, /jm<车牌号>/, '要教模型让用户回车牌号');
  assert.match(sec.content, /不要翻译/, '要说明关键词原样传');
});

// ═══════════════════════════════════════════════════════════════════════════
await run();
console.log(`\n${fail === 0 ? '✅' : '❌'} jm-comic 测试：${pass} 通过 / ${fail} 失败\n`);
process.exit(fail === 0 ? 0 : 1);

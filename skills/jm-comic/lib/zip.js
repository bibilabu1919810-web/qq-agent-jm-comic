// 最小 ZIP 打包（零依赖，只用 node:zlib 的裸 deflate）。
//
// 用途：当用户不想做分段还原时，把服务器返回的原始图片直接打包成 zip 发出去
// （原图不经二次编码，最大程度保留画质；也不用担心某个本子的段数判错）。
//
// 为什么不用 jszip / archiver：需求只有一个 —— 存一批已经压缩过的图片。
// 图片本身几乎不可再压缩，所以**用 stored（不压缩）最省事也最快**，
// 这样连 deflate 都不需要，只要按 ZIP 规范拼本地头 + 中央目录就行。
//
// ⚠️ 用 stored 而不是 deflate 是刻意的：JPEG/WebP 再 deflate 通常只能省 0~2%，
// 却要多花一遍 CPU，还让实现复杂（需要 zlib 裸流 + 正确的压缩标志）。
import fs from 'node:fs';
import path from 'node:path';

/** ZIP 里用的 DOS 时间格式（1980 起算）。 */
function dosDateTime(d = new Date()) {
  const year = Math.max(1980, d.getFullYear());
  const time = ((d.getHours() & 0x1f) << 11) | ((d.getMinutes() & 0x3f) << 5) | ((Math.floor(d.getSeconds() / 2)) & 0x1f);
  const date = (((year - 1980) & 0x7f) << 9) | (((d.getMonth() + 1) & 0x0f) << 5) | (d.getDate() & 0x1f);
  return { time, date };
}

/**
 * 把一批文件打包成 ZIP（stored，不压缩）。
 *
 * @param {Array<{ name: string, data: Buffer }>} files
 * @param {{ comment?: string, date?: Date }} [options]
 * @returns {Buffer}
 */
export function zipStore(files, { date = new Date() } = {}) {
  const list = (files || []).filter((f) => f && f.name && Buffer.isBuffer(f.data));
  if (!list.length) throw new Error('没有要打包的文件');

  const { time, date: dosDate } = dosDateTime(date);
  const locals = [];
  const centrals = [];
  let offset = 0;

  for (const f of list) {
    const nameBuf = Buffer.from(String(f.name).replace(/\\/g, '/'), 'utf8');
    // CRC32 是 ZIP 头里必填的（即使不压缩），不填的话解压工具会报"文件损坏"
    const crc = crc32(f.data);
    const size = f.data.length;

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);      // 本地文件头签名
    local.writeUInt16LE(20, 4);              // 解压所需版本 2.0
    local.writeUInt16LE(0x0800, 6);          // 标志位：文件名为 UTF-8
    local.writeUInt16LE(0, 8);               // 压缩方法 0 = stored
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(dosDate, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(size, 18);           // 压缩后大小
    local.writeUInt32LE(size, 22);           // 原始大小
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);              // 扩展字段长度
    nameBuf.copy(local, 30);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);    // 中央目录签名
    central.writeUInt16LE(20, 4);            // 创建版本
    central.writeUInt16LE(20, 6);            // 解压所需版本
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(time, 12);
    central.writeUInt16LE(dosDate, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(size, 20);
    central.writeUInt32LE(size, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);            // 扩展字段
    central.writeUInt16LE(0, 32);            // 注释长度
    central.writeUInt16LE(0, 34);            // 起始磁盘号
    central.writeUInt16LE(0, 36);            // 内部属性
    central.writeUInt32LE(0, 38);            // 外部属性
    central.writeUInt32LE(offset, 42);       // 本地头偏移量
    nameBuf.copy(central, 46);

    locals.push(local, f.data);
    centrals.push(central);
    offset += local.length + size;
  }

  const centralBuf = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);          // 中央目录结束记录
  end.writeUInt16LE(0, 4);
  end.writeUInt16LE(0, 6);
  end.writeUInt16LE(list.length, 8);
  end.writeUInt16LE(list.length, 10);
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(0, 20);                  // 注释长度

  return Buffer.concat([...locals, centralBuf, end]);
}

// ── CRC32（ZIP 规范要求，标准多项式 0xEDB88320）────────────────────────────
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** 把磁盘上的文件读进来打包（自动按扩展名排序，保证 00001 在前）。 */
export function zipDirectory(files, { toName = (f) => path.basename(f) } = {}) {
  const sorted = [...files].sort((a, b) => String(a).localeCompare(String(b), undefined, { numeric: true }));
  return zipStore(sorted.map((f) => ({ name: toName(f), data: fs.readFileSync(f) })));
}

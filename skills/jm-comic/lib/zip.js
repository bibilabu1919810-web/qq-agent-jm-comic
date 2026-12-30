// 零依赖 ZIP 打包、PKWARE 传统 ZipCrypto 口令加密与防 Zip Bomb/Zip Slip 安全解包（v2.2 审计加固版）。
//
// 审计加固项：
// - R-M8：单成员与总展开上限与 crypto-vault 统一对齐（240 MiB 明文 / 250 MiB 总量），确保合法写出的包必能读回
// - R-L2：sanitizeArchiveMemberName 截断超长文件名时按 Unicode 码点保留完整扩展名，不再丢失 .pdf/.cbz

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const WIN_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;

export const DEFAULT_ZIP_LIMITS = {
  maxEntries: 500,
  maxEntryBytes: 240 * 1024 * 1024,
  maxTotalBytes: 250 * 1024 * 1024,
  maxRatio: 200
};

// ── CRC32（标准 IEEE 802.3 多项式 0xEDB88320）──────────────────────────────
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function isAsciiPassword(password) {
  return /^[\x20-\x7e]+$/.test(String(password ?? ''));
}

/** 按 Unicode 码点安全截断单段文件名并保留原扩展名（R-L2 / M9）。 */
function toWellFormedStr(raw) {
  const s = String(raw ?? '');
  if (typeof s.toWellFormed === 'function') return s.toWellFormed();
  return s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '\uFFFD');
}

function truncateSegmentPreserveExt(segment, maxCodePoints = 120) {
  const wf = toWellFormedStr(segment);
  const cps = Array.from(wf);
  if (cps.length <= maxCodePoints) return wf;
  const ext = path.posix.extname(wf);
  const extCps = Array.from(ext);
  if (ext && extCps.length <= 16 && extCps.length < maxCodePoints) {
    const stemCps = Array.from(wf.slice(0, wf.length - ext.length));
    const keptStem = stemCps.slice(0, maxCodePoints - extCps.length).join('').replace(/[. ]+$/g, '');
    return `${keptStem || 'file'}${ext}`;
  }
  return cps.slice(0, maxCodePoints).join('').replace(/[. ]+$/g, '') || 'file';
}

/**
 * 清理归档成员名，消除 Zip Slip、盘符注入、Windows 保留名、孤立代理项与长名截断丢扩展名风险（M12 / R-L2 / M9）。
 */
export function sanitizeArchiveMemberName(rawName, fallback = 'file.bin') {
  const s = toWellFormedStr(rawName)
    .replace(/\0/g, '')
    .replace(/\\/g, '/')
    .replace(/^[a-zA-Z]:/, '');
  const parts = s.split('/').map((seg) => seg.trim()).filter(Boolean);
  const safeParts = [];
  for (const seg of parts) {
    if (seg === '.' || seg === '..') continue;
    let clean = seg.replace(/[<>:"|?*\x00-\x1f]/g, '_').replace(/[. ]+$/g, '');
    if (!clean || clean === '.' || clean === '..') continue;
    if (WIN_RESERVED_RE.test(clean)) clean = `_${clean}`;
    safeParts.push(truncateSegmentPreserveExt(clean, 120));
  }
  return safeParts.length ? safeParts.join('/') : fallback;
}

function dosDateTime(d = new Date()) {
  const year = Math.max(1980, d.getFullYear());
  const time = ((d.getHours() & 0x1f) << 11) | ((d.getMinutes() & 0x3f) << 5) | ((Math.floor(d.getSeconds() / 2)) & 0x1f);
  const date = (((year - 1980) & 0x7f) << 9) | (((d.getMonth() + 1) & 0x0f) << 5) | (d.getDate() & 0x1f);
  return { time, date };
}

// ── PKWARE 传统 ZipCrypto 状态机 ───────────────────────────────────────────

function createZipCryptoState(password) {
  const keys = new Uint32Array([0x12345678, 0x23456789, 0x34567890]);
  const update = (byte) => {
    keys[0] = (CRC_TABLE[(keys[0] ^ byte) & 0xff] ^ (keys[0] >>> 8)) >>> 0;
    keys[1] = (Math.imul((keys[1] + (keys[0] & 0xff)) >>> 0, 134775813) + 1) >>> 0;
    keys[2] = (CRC_TABLE[(keys[2] ^ (keys[1] >>> 24)) & 0xff] ^ (keys[2] >>> 8)) >>> 0;
  };
  const decryptByte = () => {
    const temp = (keys[2] | 2) >>> 0;
    return (Math.imul(temp, temp ^ 1) >>> 8) & 0xff;
  };

  const passBuf = Buffer.from(String(password ?? ''), 'utf8');
  for (let i = 0; i < passBuf.length; i++) update(passBuf[i]);

  return {
    encryptBuffer(plain, crc) {
      const header = crypto.randomBytes(12);
      header[11] = (crc >>> 24) & 0xff;
      const out = Buffer.allocUnsafe(12 + plain.length);
      for (let i = 0; i < 12; i++) {
        const c = header[i];
        out[i] = c ^ decryptByte();
        update(c);
      }
      for (let i = 0; i < plain.length; i++) {
        const c = plain[i];
        out[12 + i] = c ^ decryptByte();
        update(c);
      }
      return out;
    },
    decryptBuffer(enc, expectedCheckByte) {
      if (enc.length < 12) throw new Error('加密 ZIP 数据长度异常');
      const header = Buffer.allocUnsafe(12);
      for (let i = 0; i < 12; i++) {
        const p = enc[i] ^ decryptByte();
        update(p);
        header[i] = p;
      }
      if (expectedCheckByte !== undefined && header[11] !== expectedCheckByte) {
        throw new Error('ZIP 解压密码错误');
      }
      const out = Buffer.allocUnsafe(enc.length - 12);
      for (let i = 12; i < enc.length; i++) {
        const p = enc[i] ^ decryptByte();
        update(p);
        out[i - 12] = p;
      }
      return out;
    }
  };
}

export function zipStore(files, { date = new Date(), password = '', comment = '' } = {}) {
  const list = (files || []).filter((f) => f && f.name && Buffer.isBuffer(f.data));
  if (!list.length) throw new Error('没有要打包的文件');

  const { time, date: dosDate } = dosDateTime(date);
  const useCrypto = Boolean(password && String(password).length > 0);
  const flags = 0x0800 | (useCrypto ? 0x0001 : 0);
  const locals = [];
  const centrals = [];
  const usedNames = new Set();
  let offset = 0;

  for (let idx = 0; idx < list.length; idx++) {
    const f = list[idx];
    let cleanName = sanitizeArchiveMemberName(f.name, `entry_${String(idx + 1).padStart(5, '0')}.bin`);
    if (usedNames.has(cleanName.toLowerCase())) {
      const ext = path.posix.extname(cleanName);
      const stem = cleanName.slice(0, cleanName.length - ext.length);
      let seq = 2;
      while (usedNames.has(`${stem}_${seq}${ext}`.toLowerCase())) seq++;
      cleanName = `${stem}_${seq}${ext}`;
    }
    usedNames.add(cleanName.toLowerCase());

    const nameBuf = Buffer.from(cleanName, 'utf8');
    const crc = crc32(f.data);
    const uncompressedSize = f.data.length;
    const payload = useCrypto ? createZipCryptoState(password).encryptBuffer(f.data, crc) : f.data;
    const compressedSize = payload.length;

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(dosDate, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compressedSize, 18);
    local.writeUInt32LE(uncompressedSize, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    nameBuf.copy(local, 30);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(time, 12);
    central.writeUInt16LE(dosDate, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressedSize, 20);
    central.writeUInt32LE(uncompressedSize, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);

    locals.push(local, payload);
    centrals.push(central);
    offset += local.length + compressedSize;
  }

  const centralBuf = Buffer.concat(centrals);
  const commentBuf = Buffer.from(String(comment || ''), 'utf8');
  const end = Buffer.alloc(22 + commentBuf.length);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(0, 4);
  end.writeUInt16LE(0, 6);
  end.writeUInt16LE(list.length, 8);
  end.writeUInt16LE(list.length, 10);
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(commentBuf.length, 20);
  if (commentBuf.length) commentBuf.copy(end, 22);

  return Buffer.concat([...locals, centralBuf, end]);
}

export function zipEncryptedStore(files, password, options = {}) {
  if (!password || !String(password).length) {
    throw new Error('zipEncryptedStore 必须提供非空密码');
  }
  return zipStore(files, { ...options, password });
}

export function zipExtract(buf, {
  password = '',
  requireEncrypted = false,
  maxEntries = DEFAULT_ZIP_LIMITS.maxEntries,
  maxEntryBytes = DEFAULT_ZIP_LIMITS.maxEntryBytes,
  maxTotalBytes = DEFAULT_ZIP_LIMITS.maxTotalBytes,
  maxRatio = DEFAULT_ZIP_LIMITS.maxRatio,
  firstOnly = false
} = {}) {
  if (!Buffer.isBuffer(buf) || buf.length < 22) {
    throw new Error('不是有效的 ZIP 文件');
  }

  let eocdOffset = -1;
  const minPos = Math.max(0, buf.length - 65557);
  for (let pos = buf.length - 22; pos >= minPos; pos--) {
    if (buf.readUInt32LE(pos) === 0x06054b50) {
      eocdOffset = pos;
      break;
    }
  }
  if (eocdOffset < 0) throw new Error('ZIP 文件缺少中央目录结束记录（EOCD）');

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  if (totalEntries === 0) throw new Error('ZIP 归档为空');
  if (totalEntries > maxEntries) {
    throw new Error(`ZIP 条目数（${totalEntries}）超过安全上限（${maxEntries}）`);
  }
  if (cdOffset + cdSize > eocdOffset || cdOffset > buf.length) {
    throw new Error('ZIP 中央目录边界越界');
  }

  const descriptors = [];
  let cursor = cdOffset;
  let declaredTotal = 0;

  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > cdOffset + cdSize || buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error('ZIP 中央目录损坏');
    }
    const flags = buf.readUInt16LE(cursor + 8);
    const method = buf.readUInt16LE(cursor + 10);
    const expectedCrc = buf.readUInt32LE(cursor + 16);
    const compSize = buf.readUInt32LE(cursor + 20);
    const uncompSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const localOffset = buf.readUInt32LE(cursor + 42);
    if (cursor + 46 + nameLen + extraLen + commentLen > cdOffset + cdSize) {
      throw new Error('ZIP 中央目录条目越界');
    }
    const rawName = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString('utf8');
    cursor += 46 + nameLen + extraLen + commentLen;

    if (rawName.endsWith('/') && uncompSize === 0 && compSize === 0) continue;

    if (localOffset + 30 > cdOffset || buf.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new Error(`ZIP 条目 ${rawName} 本地头损坏或越界`);
    }
    const lMethod = buf.readUInt16LE(localOffset + 8);
    const lNameLen = buf.readUInt16LE(localOffset + 26);
    const lExtraLen = buf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    if (lMethod !== method) {
      throw new Error(`ZIP 条目 ${rawName} 本地头与中央目录压缩方式不一致`);
    }
    if (dataStart > cdOffset || (dataStart + compSize) > cdOffset) {
      throw new Error(`ZIP 条目 ${rawName} 数据区间越界`);
    }
    const encrypted = (flags & 0x0001) !== 0;
    if (requireEncrypted && !encrypted) {
      throw new Error(`拒绝处理未加密的普通 ZIP 条目：${rawName}`);
    }
    if (uncompSize > maxEntryBytes) {
      throw new Error(`ZIP 条目 ${rawName} 声明展开大小（${uncompSize}B）超过单文件上限（${maxEntryBytes}B）`);
    }
    declaredTotal += uncompSize;
    if (declaredTotal > maxTotalBytes) {
      throw new Error(`ZIP 累计展开大小超过安全上限（${maxTotalBytes}B）`);
    }
    if (method === 8 && uncompSize > 0) {
      const effectiveComp = Math.max(1, encrypted ? Math.max(1, compSize - 12) : compSize);
      if ((uncompSize / effectiveComp) > maxRatio) {
        throw new Error(`ZIP 条目 ${rawName} 压缩比异常（>${maxRatio}x），疑似 Zip Bomb 已拒绝`);
      }
    }

    descriptors.push({
      name: rawName,
      flags,
      method,
      expectedCrc,
      compSize,
      uncompSize,
      localOffset,
      dataStart,
      encrypted
    });
    if (firstOnly) break;
  }

  if (!descriptors.length) throw new Error('ZIP 归档内无有效文件条目');

  const entries = [];
  let actualTotal = 0;

  for (const d of descriptors) {
    let rawData = buf.subarray(d.dataStart, d.dataStart + d.compSize);
    if (d.encrypted) {
      if (!password) throw new Error(`ZIP 条目 ${d.name} 已加密，请提供密码`);
      const usesDataDesc = (d.flags & 0x0008) !== 0;
      const checkByte = usesDataDesc
        ? ((buf.readUInt16LE(d.localOffset + 10) >>> 8) & 0xff)
        : ((d.expectedCrc >>> 24) & 0xff);
      rawData = createZipCryptoState(password).decryptBuffer(rawData, checkByte);
    }

    const remaining = Math.max(0, maxTotalBytes - actualTotal);
    const entryCap = Math.min(maxEntryBytes, remaining);

    let plain;
    if (d.method === 0) {
      if (rawData.length > entryCap) {
        throw new Error(`ZIP 条目 ${d.name} 展开大小超过安全预算（${entryCap}B）`);
      }
      plain = Buffer.from(rawData);
    } else if (d.method === 8) {
      try {
        plain = zlib.inflateRawSync(rawData, { maxOutputLength: entryCap });
      } catch (e) {
        if (e?.code === 'ERR_BUFFER_TOO_LARGE' || /maxOutputLength/i.test(String(e?.message))) {
          throw new Error(`ZIP 条目 ${d.name} 实际展开大小超出安全上限（疑似 Zip Bomb 已拦截）`);
        }
        throw new Error(`ZIP 条目 ${d.name} 解压失败（密码错误或数据损坏）`);
      }
      if (plain.length > 0 && (plain.length / Math.max(1, rawData.length)) > maxRatio) {
        throw new Error(`ZIP 条目 ${d.name} 实际压缩比超过上限（${maxRatio}x），已拦截`);
      }
    } else {
      throw new Error(`不支持的 ZIP 压缩方式：${d.method}`);
    }

    actualTotal += plain.length;
    if (actualTotal > maxTotalBytes) {
      throw new Error(`ZIP 实际累计展开大小超过安全上限（${maxTotalBytes}B）`);
    }

    const actualCrc = crc32(plain);
    if (actualCrc !== d.expectedCrc) {
      throw new Error(d.encrypted
        ? `ZIP 解压密码错误或文件损坏（${d.name} CRC32 校验失败）`
        : `ZIP 条目损坏（${d.name} CRC32 校验失败）`);
    }
    entries.push({ name: d.name, data: plain, encrypted: d.encrypted, crc: actualCrc });
  }
  return entries;
}

export function zipDirectory(files, { toName = (f) => path.basename(f), password = '' } = {}) {
  const sorted = [...files].sort((a, b) => String(a).localeCompare(String(b), undefined, { numeric: true }));
  return zipStore(sorted.map((f) => ({ name: toName(f), data: fs.readFileSync(f) })), { password });
}

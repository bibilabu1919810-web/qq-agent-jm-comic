// 零依赖 PDF 生成器（v2.1 审计加固版）。
//
// 审计加固项：
// - L4：按 Unicode 码点安全截断标题/作者，绝不拆分 Emoji 代理对；使用迭代取最大对象编号避免大数组展开栈溢出。

import crypto from 'node:crypto';

function pageSizeFor(width, height, { dpi = 150, maxPt = 842 } = {}) {
  const scale = 72 / dpi;
  let w = Math.max(1, width) * scale;
  let h = Math.max(1, height) * scale;
  const longest = Math.max(w, h);
  if (longest > maxPt) {
    const k = maxPt / longest;
    w *= k;
    h *= k;
  }
  return { w: Math.round(w * 100) / 100, h: Math.round(h * 100) / 100 };
}

/** 按 Unicode 码点截断，避免将 UTF-16 代理对（如 Emoji）拦腰截断（L4）。 */
export function sliceCodePoints(str, maxCodePoints) {
  const cps = Array.from(String(str ?? ''));
  return cps.length <= maxCodePoints ? cps.join('') : cps.slice(0, maxCodePoints).join('');
}

function pdfText(str, maxCodePoints = 200) {
  const safe = sliceCodePoints(str, maxCodePoints);
  const raw = Buffer.concat([Buffer.from([0xFE, 0xFF]), Buffer.from(safe, 'utf16le').swap16()]);
  return `<${raw.toString('hex')}>`;
}

function streamObject(data, dict) {
  const head = Buffer.from(`${dict ? `<< ${dict} ` : '<< '}/Length ${data.length} >>\nstream\n`, 'latin1');
  const tail = Buffer.from('\nendstream\n', 'latin1');
  return Buffer.concat([head, data, tail]);
}

function isJpeg(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 4 && buf[0] === 0xFF && buf[1] === 0xD8;
}

export function buildPdf(pages, { title = '', author = '', dpi = 150, maxPt = 842 } = {}) {
  const list = (pages || []).filter((p) => p && isJpeg(p.buf) && p.width > 0 && p.height > 0);
  if (!list.length) throw new Error('没有可写入 PDF 的有效 JPEG 页面');

  const fileId = crypto.randomBytes(16);
  const catalogNum = 1;
  const pagesNum = 2;
  const firstPageNum = 3;
  const infoNum = firstPageNum + list.length * 3;
  const hasInfo = Boolean(title || author);

  const entries = [];
  const add = (num, body) => {
    entries.push({ num, bytes: Buffer.isBuffer(body) ? body : Buffer.from(body, 'latin1') });
  };

  const kids = [];
  const pageObjects = [];
  list.forEach((p, i) => {
    const pageNum = firstPageNum + i * 3;
    kids.push(`${pageNum} 0 R`);
    pageObjects.push({
      pageNum,
      contentNum: pageNum + 1,
      imageNum: pageNum + 2,
      size: pageSizeFor(p.width, p.height, { dpi, maxPt })
    });
  });

  add(catalogNum, `<< /Type /Catalog /Pages ${pagesNum} 0 R >>\n`);
  add(pagesNum, `<< /Type /Pages /Count ${list.length} /Kids [${kids.join(' ')}] >>\n`);

  list.forEach((p, i) => {
    const { pageNum, contentNum, imageNum, size } = pageObjects[i];
    const { w, h } = size;

    add(
      pageNum,
      `<< /Type /Page /Parent ${pagesNum} 0 R `
      + `/MediaBox [0 0 ${w} ${h}] `
      + `/Resources << /XObject << /Im0 ${imageNum} 0 R >> >> `
      + `/Contents ${contentNum} 0 R >>\n`
    );

    const content = `q\n${w} 0 0 ${h} 0 0 cm\n/Im0 Do\nQ\n`;
    add(contentNum, streamObject(Buffer.from(content, 'latin1'), null));

    const colorSpace = p.channels === 1 ? '/DeviceGray' : '/DeviceRGB';
    const imgDict = `/Type /XObject /Subtype /Image /Width ${Math.round(p.width)} /Height ${Math.round(p.height)} `
      + `/ColorSpace ${colorSpace} /BitsPerComponent 8 /Filter /DCTDecode`;
    add(imageNum, streamObject(p.buf, imgDict));
  });

  if (hasInfo) {
    const fields = [];
    if (title) fields.push(`/Title ${pdfText(title, 200)}`);
    if (author) fields.push(`/Author ${pdfText(author, 120)}`);
    fields.push(`/Producer ${pdfText('jm-comic-studio', 64)}`);
    add(infoNum, `<< ${fields.join(' ')} >>\n`);
  }

  entries.sort((a, b) => a.num - b.num);

  const header = Buffer.from('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n', 'latin1');
  const chunks = [header];
  let offset = header.length;
  const offsets = new Map();
  let maxNum = 0;

  for (const e of entries) {
    if (e.num > maxNum) maxNum = e.num;
    const head = Buffer.from(`${e.num} 0 obj\n`, 'latin1');
    const tail = Buffer.from('endobj\n', 'latin1');
    offsets.set(e.num, offset);
    offset += head.length + e.bytes.length + tail.length;
    chunks.push(head, e.bytes, tail);
  }

  const xrefStart = offset;
  let xref = `xref\n0 ${maxNum + 1}\n0000000000 65535 f \n`;
  for (let n = 1; n <= maxNum; n++) {
    const off = offsets.get(n);
    xref += off === undefined
      ? '0000000000 65535 f \n'
      : `${String(off).padStart(10, '0')} 00000 n \n`;
  }

  const idHex = fileId.toString('hex');
  const trailer = `trailer\n<< /Size ${maxNum + 1} /Root ${catalogNum} 0 R`
    + (hasInfo ? ` /Info ${infoNum} 0 R` : '')
    + ` /ID [<${idHex}> <${idHex}>] >>\n`
    + `startxref\n${xrefStart}\n%%EOF\n`;

  chunks.push(Buffer.from(xref, 'latin1'), Buffer.from(trailer, 'latin1'));
  const buf = Buffer.concat(chunks);
  return { buf, bytes: buf.length, pages: list.length };
}

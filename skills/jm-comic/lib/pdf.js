// 最小 PDF 生成器（零依赖，直接拼字节）。
//
// ── 为什么自己拼而不引 pdfkit ─────────────────────────────────────────────
// 需求很窄：把一批 JPEG 一页一张排进去。引 pdfkit 会多一个几百 KB 的依赖树，
// 而 PDF 里嵌 JPEG 本来就只是「一条 DCTDecode 流 + 一页一个 XObject」，
// 自己拼不到 200 行，还省掉一个依赖。
//
// ── 为什么不做加密（早期版本做过，已移除）──────────────────────────────────
// 早先这里实现过 PDF 标准安全处理器 R3（RC4-128）来给 PDF 上密码。移除的原因：
//   · RC4 在密码学上早就不安全，它挡不住真想看的人，只能挡住"顺手点开预览"
//   · 一旦加密，**文件打不开时别人没法判断到底是密码问题还是文件坏了** ——
//     对要发给一群人用的技能来说，可排障性比那点遮挡价值重要得多
//   · 它把生成器从 ~200 行推到 ~254 行，且加密路径没法用普通 PDF 工具自查
// 现在的产出是**纯明文 PDF**：任何阅读器都能打开，出问题一眼可见。
import crypto from 'node:crypto';

// ── PDF 拼装 ───────────────────────────────────────────────────────────────

/** 单位换算：1pt = 1/72 inch；默认 150 DPI 下 1px ≈ 0.48pt。 */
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

/**
 * 文本字符串 → PDF 十六进制串。
 * 用 UTF-16BE + BOM，中文标题才不会变成乱码（PDFDocEncoding 装不下中日韩）。
 */
function pdfText(str) {
  const raw = Buffer.concat([Buffer.from([0xFE, 0xFF]), Buffer.from(String(str ?? ''), 'utf16le').swap16()]);
  return `<${raw.toString('hex')}>`;
}

/** 拼一条流对象。 */
function streamObject(data, dict) {
  const head = Buffer.from(`${dict ? `<< ${dict} ` : '<< '}/Length ${data.length} >>\nstream\n`, 'latin1');
  const tail = Buffer.from('\nendstream\n', 'latin1');
  return Buffer.concat([head, data, tail]);
}

/**
 * 把一批 JPEG 拼成一个 PDF。
 *
 * @param {Array<{ buf: Buffer, width: number, height: number }>} pages
 * @param {{ title?: string, dpi?: number }} [options]
 * @returns {{ buf: Buffer, bytes: number, pages: number }}
 */
export function buildPdf(pages, { title = '', dpi = 150 } = {}) {
  const list = (pages || []).filter((p) => p && Buffer.isBuffer(p.buf) && p.buf.length);
  if (!list.length) throw new Error('没有可写入 PDF 的页面');

  // fileId 只写进 trailer 的 /ID（文档标识）。没有加密之后它不参与任何密钥推导，
  // 但规范要求 /ID 存在，所以这里仍生成一个。
  const fileId = crypto.randomBytes(16);

  // 对象编号：1=Catalog 2=Pages，随后每页 3 个，末尾 Info
  const catalogNum = 1;
  const pagesNum = 2;
  const firstPageNum = 3;
  const infoNum = firstPageNum + list.length * 3;

  const entries = [];                       // { num, bytes }
  const add = (num, body) => {
    entries.push({ num, bytes: Buffer.isBuffer(body) ? body : Buffer.from(body, 'latin1') });
  };

  const kids = [];
  const pageObjects = [];
  list.forEach((p, i) => {
    const pageNum = firstPageNum + i * 3;
    kids.push(`${pageNum} 0 R`);
    pageObjects.push({ pageNum, contentNum: pageNum + 1, imageNum: pageNum + 2, size: pageSizeFor(p.width, p.height, { dpi }) });
  });

  // ── 1. Catalog ──
  add(catalogNum, `<< /Type /Catalog /Pages ${pagesNum} 0 R >>\n`);

  // ── 2. Pages ──
  add(pagesNum, `<< /Type /Pages /Count ${list.length} /Kids [${kids.join(' ')}] >>\n`);

  // ── 每页：Page / Contents / Image XObject ──
  list.forEach((p, i) => {
    const { pageNum, contentNum, imageNum, size } = pageObjects[i];
    const { w, h } = size;

    add(pageNum, `<< /Type /Page /Parent ${pagesNum} 0 R `
      + `/MediaBox [0 0 ${w} ${h}] `
      + `/Resources << /XObject << /Im0 ${imageNum} 0 R >> >> `
      + `/Contents ${contentNum} 0 R >>\n`);

    // JPEG 拉满整页：cm 把单位方块缩放到页面大小，Do 画出来
    const content = `q\n${w} 0 0 ${h} 0 0 cm\n/Im0 Do\nQ\n`;
    add(contentNum, streamObject(Buffer.from(content, 'latin1'), null));

    // 图像流：DCTDecode 就是「流里是一份完整 JPEG」，PDF 阅读器不用再解码
    const imgDict = `/Type /XObject /Subtype /Image /Width ${Math.round(p.width)} /Height ${Math.round(p.height)} `
      + `/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode`;
    add(imageNum, streamObject(p.buf, imgDict));
  });

  // ── Info（标题）──
  if (title) {
    add(infoNum, `<< /Title ${pdfText(title.slice(0, 200))} `
      + `/Producer ${pdfText('qq-agent-jm-comic')} >>\n`);
  }

  // ── 组装 + xref ──
  // xref 里每个对象必须按编号升序，且偏移量是**绝对字节位置**，所以先排好再拼。
  entries.sort((a, b) => a.num - b.num);

  const header = Buffer.from('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n', 'latin1');
  const chunks = [header];
  let offset = header.length;
  const offsets = new Map();

  for (const e of entries) {
    // 每个对象的绝对起始偏移量必须精确 —— 用显式累加，不靠数组下标反推
    const head = Buffer.from(`${e.num} 0 obj\n`, 'latin1');
    const tail = Buffer.from('endobj\n', 'latin1');
    offsets.set(e.num, offset);
    offset += head.length + e.bytes.length + tail.length;
    chunks.push(head, e.bytes, tail);
  }

  const maxNum = Math.max(...entries.map((e) => e.num));
  const xrefStart = offset;
  let xref = `xref\n0 ${maxNum + 1}\n0000000000 65535 f \n`;
  for (let n = 1; n <= maxNum; n++) {
    const off = offsets.get(n);
    xref += off === undefined
      ? '0000000000 65535 f \n'
      : `${String(off).padStart(10, '0')} 00000 n \n`;
  }

  const trailer = `trailer\n<< /Size ${maxNum + 1} /Root ${catalogNum} 0 R`
    + (title ? ` /Info ${infoNum} 0 R` : '')
    + ` /ID [<${fileId.toString('hex')}> <${fileId.toString('hex')}>] >>\n`
    + `startxref\n${xrefStart}\n%%EOF\n`;

  chunks.push(Buffer.from(xref, 'latin1'), Buffer.from(trailer, 'latin1'));

  const buf = Buffer.concat(chunks);
  return { buf, bytes: buf.length, pages: list.length };
}

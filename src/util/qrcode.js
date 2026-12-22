/**
 * 零依赖 QR 码编码器（字节模式，纠错等级 M，版本 1-8）。
 * 用于把 otpauth:// 链接渲染为二维码（MFA 设置页）。
 * 参考 ISO/IEC 18004；实现只覆盖本项目的需要（UTF-8 字节、M 级、≤ 152 字节）。
 */

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) GF_EXP[i] = GF_EXP[i - 255];
}
function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

/** 生成多项式（n 个纠错码字）。 */
function rsGenerator(n) {
  let poly = [1];
  for (let i = 0; i < n; i += 1) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

/** 计算 n 个纠错码字。 */
function rsEncode(data, n) {
  const gen = rsGenerator(n);
  const out = new Array(n).fill(0);
  for (const byte of data) {
    const factor = byte ^ out[0];
    out.shift();
    out.push(0);
    if (factor !== 0) {
      // gen[0] 是最高次项系数 1，移位寄存器只用 gen[1..n]
      for (let j = 0; j < n; j += 1) {
        out[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return out;
}

/* 版本 → { 总码字, 每块数据码字数数组（按块顺序）, 每块纠错码字数 } —— M 级 */
const VERSION_TABLE = {
  1: { total: 26, dataBlocks: [16], ecPerBlock: 10, align: [] },
  2: { total: 44, dataBlocks: [28], ecPerBlock: 16, align: [6, 18] },
  3: { total: 70, dataBlocks: [44], ecPerBlock: 26, align: [6, 22] },
  4: { total: 100, dataBlocks: [32, 32], ecPerBlock: 18, align: [6, 26] },
  5: { total: 134, dataBlocks: [43, 43], ecPerBlock: 24, align: [6, 30] },
  6: { total: 172, dataBlocks: [27, 27, 27, 27], ecPerBlock: 16, align: [6, 34] },
  7: { total: 196, dataBlocks: [31, 31, 31, 31], ecPerBlock: 18, align: [6, 22, 38] },
  8: { total: 242, dataBlocks: [38, 38, 39, 39], ecPerBlock: 22, align: [6, 24, 42] },
  9: { total: 292, dataBlocks: [36, 36, 36, 37, 37], ecPerBlock: 22, align: [6, 26, 46] },
  10: { total: 346, dataBlocks: [43, 43, 43, 43, 44], ecPerBlock: 26, align: [6, 28, 50] },
};

function dataCapacity(version) {
  return VERSION_TABLE[version].dataBlocks.reduce((a, b) => a + b, 0);
}

/** 选择能容纳 payload 的最小版本。 */
function pickVersion(byteLength) {
  for (let v = 1; v <= 10; v += 1) {
    // 字节模式：4 位模式 + 8 位长度（V1-9） + 数据 + 4 位终止符
    const bits = 4 + 8 + byteLength * 8 + 4;
    if (bits <= dataCapacity(v) * 8) return v;
  }
  throw new Error('QR 数据过长（最大 213 字节）');
}

/** 把字节流编码为数据码字（含模式、长度、终止符、填充）。 */
function encodeData(bytes, version) {
  const bits = [];
  const push = (value, length) => { for (let i = length - 1; i >= 0; i -= 1) bits.push((value >>> i) & 1); };
  push(0b0100, 4); // 字节模式
  push(bytes.length, 8); // 版本 1-9 字符计数 8 位
  for (const b of bytes) push(b, 8);
  const capacityBits = dataCapacity(version) * 8;
  push(0, Math.min(4, capacityBits - bits.length)); // 终止符
  while (bits.length % 8 !== 0) bits.push(0);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j += 1) byte = (byte << 1) | bits[i + j];
    data.push(byte);
  }
  let pad = 0xec;
  while (data.length < dataCapacity(version)) {
    data.push(pad);
    pad = pad === 0xec ? 0x11 : 0xec;
  }
  return data;
}

/** 分块纠错并交织。 */
function buildCodewords(data, version) {
  const spec = VERSION_TABLE[version];
  const blocks = [];
  let offset = 0;
  for (const size of spec.dataBlocks) {
    const chunk = data.slice(offset, offset + size);
    offset += size;
    blocks.push({ data: chunk, ec: rsEncode(chunk, spec.ecPerBlock) });
  }
  const out = [];
  const maxData = Math.max(...spec.dataBlocks);
  for (let i = 0; i < maxData; i += 1) {
    for (const block of blocks) if (i < block.data.length) out.push(block.data[i]);
  }
  for (let i = 0; i < spec.ecPerBlock; i += 1) {
    for (const block of blocks) out.push(block.ec[i]);
  }
  return out;
}

/** 生成矩阵（true=黑，false=白）。 */
function buildMatrix(codewords, version) {
  const size = 17 + version * 4;
  const grid = Array.from({ length: size }, () => new Array(size).fill(false));
  const reserved = Array.from({ length: size }, () => new Array(size).fill(false));

  const set = (x, y, dark) => {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    grid[y][x] = dark;
    reserved[y][x] = true;
  };

  // 定位图案 + 分隔符
  const finder = (cx, cy) => {
    for (let dy = -4; dy <= 4; dy += 1) {
      for (let dx = -4; dx <= 4; dx += 1) {
        const x = cx + dx;
        const y = cy + dy;
        if (x < 0 || y < 0 || x >= size || y >= size) continue;
        const dist = Math.max(Math.abs(dx), Math.abs(dy));
        const dark = dist !== 2 && dist !== 4;
        set(x, y, dark);
      }
    }
  };
  finder(3, 3);
  finder(size - 4, 3);
  finder(3, size - 4);

  // 时序图案
  for (let i = 0; i < size; i += 1) {
    if (!reserved[6][i]) set(i, 6, i % 2 === 0);
    if (!reserved[i][6]) set(6, i, i % 2 === 0);
  }

  // 对齐图案
  const align = VERSION_TABLE[version].align;
  for (const cy of align) {
    for (const cx of align) {
      if ((cx === 6 && cy === 6) || (cx === 6 && cy === size - 7) || (cx === size - 7 && cy === 6)) continue;
      for (let dy = -2; dy <= 2; dy += 1) {
        for (let dx = -2; dx <= 2; dx += 1) {
          const dist = Math.max(Math.abs(dx), Math.abs(dy));
          set(cx + dx, cy + dy, dist !== 1);
        }
      }
    }
  }

  // 暗模块 + 预留格式信息区
  set(8, size - 8, true);
  for (let i = 0; i < 9; i += 1) {
    if (i !== 6) {
      reserved[8][i] = true;
      reserved[i][8] = true;
    }
  }
  for (let i = 0; i < 8; i += 1) {
    reserved[8][size - 1 - i] = true;
    reserved[size - 1 - i][8] = true;
  }

  // 版本信息（V7+）
  if (version >= 7) {
    const bits = versionBits(version);
    for (let i = 0; i < 18; i += 1) {
      const bit = ((bits >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = i % 3;
      set(size - 11 + b, a, bit);
      set(a, size - 11 + b, bit);
    }
  }

  // 数据位按之字形放置
  let bitIndex = 0;
  const totalBits = codewords.length * 8;
  let upward = true;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col -= 1;
    for (let step = 0; step < size; step += 1) {
      const y = upward ? size - 1 - step : step;
      for (const x of [col, col - 1]) {
        if (reserved[y][x]) continue;
        let bit = 0;
        if (bitIndex < totalBits) {
          bit = (codewords[bitIndex >> 3] >>> (7 - (bitIndex & 7))) & 1;
          bitIndex += 1;
        }
        grid[y][x] = bit === 1;
      }
    }
    upward = !upward;
  }

  // 选择掩码（惩罚分最低）
  let bestMask = 0;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask += 1) {
    const candidate = grid.map((row) => row.slice());
    applyMask(candidate, mask, reserved);
    writeFormat(candidate, mask, size);
    const score = penalty(candidate, size);
    if (score < bestScore) {
      bestScore = score;
      bestMask = mask;
    }
  }
  applyMask(grid, bestMask, reserved);
  writeFormat(grid, bestMask, size);
  return { grid, size, mask: bestMask };
}

function applyMask(grid, mask, reserved) {
  const size = grid.length;
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      if (reserved[y][x]) continue;
      let invert = false;
      switch (mask) {
        case 0: invert = (x + y) % 2 === 0; break;
        case 1: invert = y % 2 === 0; break;
        case 2: invert = x % 3 === 0; break;
        case 3: invert = (x + y) % 3 === 0; break;
        case 4: invert = (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0; break;
        case 5: invert = ((x * y) % 2) + ((x * y) % 3) === 0; break;
        case 6: invert = (((x * y) % 2) + ((x * y) % 3)) % 2 === 0; break;
        case 7: invert = (((x + y) % 2) + ((x * y) % 3)) % 2 === 0; break;
        default: break;
      }
      if (invert) grid[y][x] = !grid[y][x];
    }
  }
}

/** 格式信息（15 位）：EC 等级 M = 00，5 位数据 + BCH(15,5) + 掩码 0x5412。 */
function formatBits(mask) {
  const data = (0b00 << 3) | mask; // M 级
  let rem = data << 10;
  for (let i = 0; i < 5; i += 1) {
    if (rem & (1 << (14 - i))) rem ^= 0x537 << (4 - i);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function writeFormat(grid, mask, size) {
  const bits = formatBits(mask);
  const bit = (i) => ((bits >>> i) & 1) === 1;
  // 第一份：左上角周围
  for (let i = 0; i < 6; i += 1) grid[i][8] = bit(i);
  grid[7][8] = bit(6);
  grid[8][8] = bit(7);
  grid[8][7] = bit(8);
  for (let i = 9; i < 15; i += 1) grid[8][14 - i] = bit(i);
  // 第二份：右上与左下
  for (let i = 0; i < 8; i += 1) grid[8][size - 1 - i] = bit(i);
  for (let i = 8; i < 15; i += 1) grid[size - 15 + i][8] = bit(i);
  grid[size - 8][8] = true; // 暗模块
}

/** 版本信息（18 位）：6 位版本号 + BCH(18,6)。 */
function versionBits(version) {
  let rem = version << 12;
  for (let i = 0; i < 6; i += 1) {
    if (rem & (1 << (17 - i))) rem ^= 0x1f25 << (5 - i);
  }
  return (version << 12) | rem;
}

function penalty(grid, size) {
  let score = 0;
  // 规则 1：同色行/列连续 ≥5
  for (let y = 0; y < size; y += 1) {
    let run = 1;
    for (let x = 1; x < size; x += 1) {
      if (grid[y][x] === grid[y][x - 1]) run += 1;
      else { if (run >= 5) score += run - 2; run = 1; }
    }
    if (run >= 5) score += run - 2;
  }
  for (let x = 0; x < size; x += 1) {
    let run = 1;
    for (let y = 1; y < size; y += 1) {
      if (grid[y][x] === grid[y - 1][x]) run += 1;
      else { if (run >= 5) score += run - 2; run = 1; }
    }
    if (run >= 5) score += run - 2;
  }
  // 规则 2：2×2 同色块
  for (let y = 0; y < size - 1; y += 1) {
    for (let x = 0; x < size - 1; x += 1) {
      const c = grid[y][x];
      if (c === grid[y][x + 1] && c === grid[y + 1][x] && c === grid[y + 1][x + 1]) score += 3;
    }
  }
  // 规则 3：1:1:3:1:1 模式
  const pattern1 = [true, false, true, true, true, false, true, false, false, false, false];
  const pattern2 = [false, false, false, false, true, false, true, true, true, false, true];
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x <= size - 11; x += 1) {
      let m1 = true;
      let m2 = true;
      for (let k = 0; k < 11; k += 1) {
        if (grid[y][x + k] !== pattern1[k]) m1 = false;
        if (grid[y][x + k] !== pattern2[k]) m2 = false;
      }
      if (m1 || m2) score += 40;
    }
  }
  for (let x = 0; x < size; x += 1) {
    for (let y = 0; y <= size - 11; y += 1) {
      let m1 = true;
      let m2 = true;
      for (let k = 0; k < 11; k += 1) {
        if (grid[y + k][x] !== pattern1[k]) m1 = false;
        if (grid[y + k][x] !== pattern2[k]) m2 = false;
      }
      if (m1 || m2) score += 40;
    }
  }
  // 规则 4：暗模块比例
  let dark = 0;
  for (let y = 0; y < size; y += 1) for (let x = 0; x < size; x += 1) if (grid[y][x]) dark += 1;
  const ratio = (dark * 100) / (size * size);
  score += Math.floor(Math.abs(ratio - 50) / 5) * 10;
  return score;
}

/** 编码文本为 QR 矩阵。返回 { grid, size, version, mask }。 */
export function encodeQr(text) {
  const bytes = [...Buffer.from(String(text ?? ''), 'utf8')];
  const version = pickVersion(bytes.length);
  const data = encodeData(bytes, version);
  const codewords = buildCodewords(data, version);
  const matrix = buildMatrix(codewords, version);
  return { ...matrix, version };
}

/** 渲染为 SVG 字符串（不含 XML 声明，可直接内联到 HTML）。 */
export function renderQrSvg(text, options = {}) {
  const margin = options.margin ?? 4;
  const { grid, size } = encodeQr(text);
  const total = size + margin * 2;
  const rects = [];
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      if (grid[y][x]) rects.push('M' + (x + margin) + ' ' + (y + margin) + 'h1v1h-1z');
    }
  }
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + total + ' ' + total + '" shape-rendering="crispEdges" role="img" aria-label="QR code">' +
    '<rect width="' + total + '" height="' + total + '" fill="#ffffff"/>' +
    '<path d="' + rects.join('') + '" fill="#000000"/>' +
    '</svg>';
}

/** 渲染为 data URL（供 <img> 使用）。 */
export function qrDataUrl(text, options = {}) {
  return 'data:image/svg+xml;base64,' + Buffer.from(renderQrSvg(text, options), 'utf8').toString('base64');
}

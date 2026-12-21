import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { randomInt } from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const CAPTCHA_WIDTH = 320;
export const CAPTCHA_HEIGHT = 160;
export const PIECE_SIZE = 56;
/** 拼图块固定高度（原图像素）；缺口与拼图块保持同一水平线。 */
export const PIECE_Y = 52;

const RAW_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'raw');

/* ------------------------------ 拼图形状 ------------------------------ */

function inRect(px, py, x0, y0, x1, y1) {
  return px >= x0 && px <= x1 && py >= y0 && py <= y1;
}
function inCircle(px, py, cx, cy, r) {
  const dx = px - cx;
  const dy = py - cy;
  return dx * dx + dy * dy <= r * r;
}

/**
 * 56×56 拼图块形状：主体 + 顶部凸起 + 右侧凸起 - 左侧凹口。
 * 与 legacy 模式前端 SVG mask 使用同一几何形状（见 src/captcha/image.js 与 public/captcha.js）。
 */
export function insidePiece(px, py) {
  const body = inRect(px, py, 4, 12, 55, 55);
  const top = inCircle(px, py, 27, 12, 9);
  const right = inCircle(px, py, 47, 34, 9);
  const notch = inCircle(px, py, 4, 34, 9);
  return (body || top || right) && !notch;
}

function edgeOfPiece(px, py) {
  return (
    !insidePiece(px - 1, py) ||
    !insidePiece(px + 1, py) ||
    !insidePiece(px, py - 1) ||
    !insidePiece(px, py + 1)
  );
}

/* ------------------------------ 原始图加载 ------------------------------ */

/** 仅内置底图 /assets/captcha/N.jpg 支持服务端裁剪；自定义 URL 返回 null（回退兼容模式）。 */
export function rawPathForImage(imageUrl) {
  if (typeof imageUrl !== 'string' || !imageUrl.startsWith('/assets/captcha/')) return null;
  const name = imageUrl.slice('/assets/captcha/'.length).split('?')[0];
  if (!/^[A-Za-z0-9_-]+\.(jpg|jpeg|png|webp)$/i.test(name)) return null;
  return path.join(RAW_DIR, name.replace(/\.[a-z0-9]+$/i, '') + '.rgb');
}

/** 读取原始 RGB 像素（320×160×3）。缺失或尺寸不符时返回 null。 */
export function loadRawForImage(imageUrl) {
  const file = rawPathForImage(imageUrl);
  if (!file) return null;
  try {
    const buf = fs.readFileSync(file);
    return buf.length === CAPTCHA_WIDTH * CAPTCHA_HEIGHT * 3 ? buf : null;
  } catch {
    return null;
  }
}

/** 随机生成缺口位置：难度越高，可选范围越窄且越靠右。y 固定以保证拼图与缺口同高对齐。 */
export function randomPiecePosition(difficulty = 3) {
  const d = Math.min(5, Math.max(1, Math.floor(Number(difficulty)) || 3));
  const minX = 56 + d * 6;
  const maxX = CAPTCHA_WIDTH - PIECE_SIZE - 8;
  const span = Math.max(1, maxX - minX);
  const x = minX + randomInt(span);
  return { x, y: PIECE_Y };
}

/* ------------------------------ PNG 编码（零依赖） ------------------------------ */

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n += 1) {
  let c = n;
  for (let k = 0; k < 8; k += 1) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([length, typeBuf, data, crc]);
}

/** 将 RGBA 像素编码为 PNG。 */
export function encodePng(width, height, rgba) {
  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    raw[y * (stride + 1)] = 0;
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;  // bit depth
  ihdr[9] = 6;  // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

export function toDataUrl(png) {
  return 'data:image/png;base64,' + png.toString('base64');
}

/**
 * 生成服务端裁剪产物：
 *  - holePng：320×160 的缺口遮罩（深色拼图填充 + 白色描边，透明背景）
 *  - piecePng：56×56 的拼图块裁片（透明背景 + 白色描边）
 * 前端只拿到这两张图，不再拿到缺口坐标。
 */
export function renderCaptchaImages(raw, x, y) {
  const hole = Buffer.alloc(CAPTCHA_WIDTH * CAPTCHA_HEIGHT * 4);
  for (let py = 0; py < CAPTCHA_HEIGHT; py += 1) {
    for (let px = 0; px < CAPTCHA_WIDTH; px += 1) {
      const lx = px - x;
      const ly = py - y;
      if (lx < 0 || ly < 0 || lx >= PIECE_SIZE || ly >= PIECE_SIZE) continue;
      if (!insidePiece(lx, ly)) continue;
      const idx = (py * CAPTCHA_WIDTH + px) * 4;
      if (edgeOfPiece(lx, ly)) {
        hole[idx] = 255; hole[idx + 1] = 255; hole[idx + 2] = 255; hole[idx + 3] = 235;
      } else {
        hole[idx] = 8; hole[idx + 1] = 12; hole[idx + 2] = 20; hole[idx + 3] = 145;
      }
    }
  }

  const piece = Buffer.alloc(PIECE_SIZE * PIECE_SIZE * 4);
  for (let ly = 0; ly < PIECE_SIZE; ly += 1) {
    for (let lx = 0; lx < PIECE_SIZE; lx += 1) {
      if (!insidePiece(lx, ly)) continue;
      const idx = (ly * PIECE_SIZE + lx) * 4;
      if (edgeOfPiece(lx, ly)) {
        piece[idx] = 255; piece[idx + 1] = 255; piece[idx + 2] = 255; piece[idx + 3] = 240;
      } else {
        const si = ((y + ly) * CAPTCHA_WIDTH + (x + lx)) * 3;
        piece[idx] = raw[si];
        piece[idx + 1] = raw[si + 1];
        piece[idx + 2] = raw[si + 2];
        piece[idx + 3] = 255;
      }
    }
  }

  return {
    holePng: encodePng(CAPTCHA_WIDTH, CAPTCHA_HEIGHT, hole),
    piecePng: encodePng(PIECE_SIZE, PIECE_SIZE, piece),
  };
}

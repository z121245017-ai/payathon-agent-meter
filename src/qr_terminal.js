/**
 * Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level L, Versions 1-8)
 * for terminal half-block rendering and local offline SVG display — zero external QR API leaks.
 */

const LEVEL_L_SPECS = [
  { version: 1, size: 21, align: [], ecPerBlock: 7, blocks: 1, dataPerBlock: 19 },
  { version: 2, size: 25, align: [6, 18], ecPerBlock: 10, blocks: 1, dataPerBlock: 34 },
  { version: 3, size: 29, align: [6, 22], ecPerBlock: 15, blocks: 1, dataPerBlock: 55 },
  { version: 4, size: 33, align: [6, 26], ecPerBlock: 20, blocks: 1, dataPerBlock: 80 },
  { version: 5, size: 37, align: [6, 30], ecPerBlock: 26, blocks: 1, dataPerBlock: 108 },
  { version: 6, size: 41, align: [6, 34], ecPerBlock: 18, blocks: 2, dataPerBlock: 68 },
  { version: 7, size: 45, align: [6, 22, 38], ecPerBlock: 20, blocks: 2, dataPerBlock: 78 },
  { version: 8, size: 49, align: [6, 24, 42], ecPerBlock: 24, blocks: 2, dataPerBlock: 97 },
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsComputeRemainder(dataBytes, degree) {
  let gen = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(gen.length + 1);
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gen[j];
      next[j + 1] ^= gfMul(gen[j], GF_EXP[i]);
    }
    gen = next;
  }
  const rem = new Uint8Array(degree);
  for (const byte of dataBytes) {
    const factor = byte ^ rem[0];
    rem.copyWithin(0, 1);
    rem[degree - 1] = 0;
    for (let j = 0; j < degree; j++) {
      rem[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return rem;
}

function pushBits(arr, val, bitLen) {
  for (let i = bitLen - 1; i >= 0; i--) {
    arr.push((val >>> i) & 1);
  }
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0;
    case 1:
      return r % 2 === 0;
    case 2:
      return c % 3 === 0;
    case 3:
      return (r + c) % 3 === 0;
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function writeFormatBits(grid, size, mask) {
  const data5 = (0b01 << 3) | mask; // ECC Level L = 01
  let rem = data5 << 10;
  for (let i = 14; i >= 10; i--) {
    if ((rem >> i) & 1) rem ^= 0x537 << (i - 10);
  }
  const fmt = ((data5 << 10) | rem) ^ 0x5412;

  const tl = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  const br = [
    [size - 1, 8], [size - 2, 8], [size - 3, 8], [size - 4, 8],
    [size - 5, 8], [size - 6, 8], [size - 7, 8],
    [8, size - 8], [8, size - 7], [8, size - 6], [8, size - 5],
    [8, size - 4], [8, size - 3], [8, size - 2], [8, size - 1],
  ];

  for (let k = 0; k < 15; k++) {
    const bit = Boolean((fmt >> (14 - k)) & 1);
    grid[tl[k][0]][tl[k][1]] = bit;
    grid[br[k][0]][br[k][1]] = bit;
  }
}

function scorePenalty(grid) {
  const n = grid.length;
  let score = 0;
  for (let r = 0; r < n; r++) {
    let runLen = 1;
    for (let c = 1; c < n; c++) {
      if (grid[r][c] === grid[r][c - 1]) {
        runLen++;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  for (let c = 0; c < n; c++) {
    let runLen = 1;
    for (let r = 1; r < n; r++) {
      if (grid[r][c] === grid[r - 1][c]) {
        runLen++;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = grid[r][c];
      if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) {
        score += 3;
      }
    }
  }
  return score;
}

export function encodeQrMatrix(text) {
  const payload = Buffer.from(String(text), "utf8");
  const spec = LEVEL_L_SPECS.find((s) => payload.length <= s.blocks * s.dataPerBlock - 2);
  if (!spec) {
    throw new Error(`QR_PAYLOAD_TOO_LONG:${payload.length}`);
  }

  const totalDataCodewords = spec.blocks * spec.dataPerBlock;
  const bits = [];
  pushBits(bits, 0b0100, 4);
  pushBits(bits, payload.length, 8);
  for (const byte of payload) {
    pushBits(bits, byte, 8);
  }
  const terminator = Math.min(4, totalDataCodewords * 8 - bits.length);
  pushBits(bits, 0, terminator);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataCodewords = new Uint8Array(totalDataCodewords);
  let byteIdx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let val = 0;
    for (let b = 0; b < 8; b++) val = (val << 1) | bits[i + b];
    dataCodewords[byteIdx++] = val;
  }
  const padBytes = [0xec, 0x11];
  let padToggle = 0;
  while (byteIdx < totalDataCodewords) {
    dataCodewords[byteIdx++] = padBytes[padToggle++ % 2];
  }

  const dataBlocks = [];
  const ecBlocks = [];
  for (let b = 0; b < spec.blocks; b++) {
    const slice = dataCodewords.subarray(b * spec.dataPerBlock, (b + 1) * spec.dataPerBlock);
    dataBlocks.push(slice);
    ecBlocks.push(rsComputeRemainder(slice, spec.ecPerBlock));
  }

  const finalCodewords = [];
  for (let i = 0; i < spec.dataPerBlock; i++) {
    for (let b = 0; b < spec.blocks; b++) finalCodewords.push(dataBlocks[b][i]);
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (let b = 0; b < spec.blocks; b++) finalCodewords.push(ecBlocks[b][i]);
  }

  const { size } = spec;
  const baseGrid = Array.from({ length: size }, () => Array(size).fill(false));
  const isFunction = Array.from({ length: size }, () => Array(size).fill(false));

  function placeFinder(top, left) {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        isFunction[r][c] = true;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onRing = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCore = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        baseGrid[r][c] = inOuter && (onRing || inCore);
      }
    }
  }

  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  for (const ar of spec.align) {
    for (const ac of spec.align) {
      if ((ar <= 8 && ac <= 8) || (ar <= 8 && ac >= size - 8) || (ar >= size - 8 && ac <= 8)) {
        continue;
      }
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          isFunction[ar + dr][ac + dc] = true;
          baseGrid[ar + dr][ac + dc] = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
        }
      }
    }
  }

  for (let i = 8; i < size - 8; i++) {
    if (!isFunction[6][i]) {
      isFunction[6][i] = true;
      baseGrid[6][i] = i % 2 === 0;
    }
    if (!isFunction[i][6]) {
      isFunction[i][6] = true;
      baseGrid[i][6] = i % 2 === 0;
    }
  }

  // Dark module and format reserve slots
  isFunction[size - 8][8] = true;
  baseGrid[size - 8][8] = true;
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      isFunction[8][i] = true;
      isFunction[i][8] = true;
    }
  }
  for (let i = 0; i < 8; i++) {
    isFunction[8][size - 1 - i] = true;
    if (i < 7) isFunction[size - 1 - i][8] = true;
  }

  if (spec.version >= 7) {
    let rem = spec.version << 12;
    for (let i = 17; i >= 12; i--) {
      if ((rem >> i) & 1) rem ^= 0x1f25 << (i - 12);
    }
    const verBits = (spec.version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = Boolean((verBits >> i) & 1);
      const a = Math.floor(i / 3);
      const b = (i % 3) + size - 11;
      isFunction[a][b] = true;
      baseGrid[a][b] = bit;
      isFunction[b][a] = true;
      baseGrid[b][a] = bit;
    }
  }

  const streamBits = [];
  for (const cw of finalCodewords) pushBits(streamBits, cw, 8);

  let bitCursor = 0;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      const r = upward ? size - 1 - vert : vert;
      for (const c of [right, right - 1]) {
        if (!isFunction[r][c]) {
          baseGrid[r][c] = bitCursor < streamBits.length ? Boolean(streamBits[bitCursor++]) : false;
        }
      }
    }
    upward = !upward;
  }

  let bestGrid = null;
  let bestPenalty = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const candidate = baseGrid.map((row, r) =>
      row.map((val, c) => (isFunction[r][c] ? val : Boolean(val ^ maskBit(mask, r, c)))),
    );
    writeFormatBits(candidate, size, mask);
    const pen = scorePenalty(candidate);
    if (pen < bestPenalty) {
      bestPenalty = pen;
      bestGrid = candidate;
    }
  }

  return bestGrid;
}

/**
 * Renders a compact 2-row-per-line Unicode half-block QR string with a 2-module quiet zone.
 * Uses explicit black-on-white ANSI colors when `ansi = true` so dark-theme terminals scan reliably.
 */
export function renderQrTerminalHalfBlocks(text, { quietZone = 2, ansi = true } = {}) {
  const matrix = encodeQrMatrix(text);
  const n = matrix.length;
  const total = n + quietZone * 2;

  const isDark = (r, c) => {
    const mr = r - quietZone;
    const mc = c - quietZone;
    if (mr < 0 || mr >= n || mc < 0 || mc >= n) return false;
    return matrix[mr][mc];
  };

  const rows = [];
  for (let r = 0; r < total; r += 2) {
    let line = "";
    for (let c = 0; c < total; c++) {
      const top = isDark(r, c);
      const bot = r + 1 < total ? isDark(r + 1, c) : false;
      if (top && bot) line += "█";
      else if (top && !bot) line += "▀";
      else if (!top && bot) line += "▄";
      else line += " ";
    }
    rows.push(ansi ? `\x1b[30;107m${line}\x1b[0m` : line);
  }
  return rows.join("\n");
}

/**
 * Renders a standalone inline `<svg>` string with crisp module rects (zero external requests).
 */
export function renderQrSvg(text, { modulePx = 8, quietZone = 4 } = {}) {
  const matrix = encodeQrMatrix(text);
  const n = matrix.length;
  const dim = (n + quietZone * 2) * modulePx;
  const rects = [];
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (matrix[r][c]) {
        const x = (c + quietZone) * modulePx;
        const y = (r + quietZone) * modulePx;
        rects.push(`<rect x="${x}" y="${y}" width="${modulePx}" height="${modulePx}"/>`);
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${dim}" height="${dim}" shape-rendering="crispEdges"><rect width="${dim}" height="${dim}" fill="#ffffff"/><g fill="#000000">${rects.join("")}</g></svg>`;
}

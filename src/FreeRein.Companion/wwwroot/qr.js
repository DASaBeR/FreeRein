// Minimal, zero-dependency, 100% local ISO/IEC 18004 QR Code (Byte mode, ECC Level L, Versions 1..15)
// SVG generator for FreeRein PC Companion (roadmap 7A). Keeps the QR pairing secret strictly on 127.0.0.1.
(function (global) {
  'use strict';

  // Version table for ECC Level L: [version, totalCodewords, ecCodewordsPerBlock, numBlocksGroup1, dataCwGroup1, numBlocksGroup2, dataCwGroup2]
  const VERSIONS_L = [
    null,
    [1, 26, 7, 1, 19, 0, 0],
    [2, 44, 10, 1, 34, 0, 0],
    [3, 70, 15, 1, 55, 0, 0],
    [4, 100, 20, 1, 80, 0, 0],
    [5, 134, 26, 1, 108, 0, 0],
    [6, 172, 18, 2, 68, 0, 0],
    [7, 196, 20, 2, 78, 0, 0],
    [8, 242, 24, 2, 97, 0, 0],
    [9, 292, 30, 2, 116, 0, 0],
    [10, 346, 18, 2, 68, 2, 69],
    [11, 404, 20, 4, 81, 0, 0],
    [12, 466, 24, 2, 92, 2, 93],
    [13, 532, 26, 4, 107, 0, 0],
    [14, 581, 30, 3, 115, 1, 116],
    [15, 655, 22, 5, 87, 1, 88],
  ];

  const ALIGN_POS = [
    [], [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34],
    [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50],
    [6, 30, 54], [6, 32, 58], [6, 34, 62], [6, 26, 46, 66], [6, 26, 48, 70],
  ];

  // GF(256) with primitive polynomial 0x11d
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (function initGf() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
  })();

  function gfMul(a, b) {
    return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGeneratorPoly(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const factor = GF_EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsRemainder(data, ecLen) {
    const gen = rsGeneratorPoly(ecLen);
    const rem = new Uint8Array(ecLen);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ rem[0];
      rem.copyWithin(0, 1);
      rem[ecLen - 1] = 0;
      for (let j = 0; j < ecLen; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
    return rem;
  }

  function encodeQrMatrix(text) {
    const bytes = new TextEncoder().encode(text);
    let spec = null;
    for (let v = 1; v < VERSIONS_L.length; v++) {
      const s = VERSIONS_L[v];
      const capData = s[3] * s[4] + s[5] * s[6];
      const countBits = v < 10 ? 8 : 16;
      const neededBits = 4 + countBits + bytes.length * 8;
      if (neededBits <= capData * 8) {
        spec = s;
        break;
      }
    }
    if (!spec) throw new Error('QR payload too large for version 1..15');

    const [version, , ecPerBlock, b1, d1, b2, d2] = spec;
    const totalDataCw = b1 * d1 + b2 * d2;
    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };

    pushBits(0b0100, 4); // Byte mode
    pushBits(bytes.length, version < 10 ? 8 : 16);
    for (const b of bytes) pushBits(b, 8);

    const maxBits = totalDataCw * 8;
    pushBits(0, Math.min(4, maxBits - bits.length));
    while (bits.length % 8 !== 0) bits.push(0);

    const dataCw = [];
    for (let i = 0; i < bits.length; i += 8) {
      let v = 0;
      for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
      dataCw.push(v);
    }
    const padBytes = [0xec, 0x11];
    let padIdx = 0;
    while (dataCw.length < totalDataCw) {
      dataCw.push(padBytes[padIdx++ & 1]);
    }

    // Split into blocks & compute RS EC
    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;
    for (let i = 0; i < b1; i++) {
      const blk = dataCw.slice(offset, offset + d1);
      offset += d1;
      dataBlocks.push(blk);
      ecBlocks.push(rsRemainder(blk, ecPerBlock));
    }
    for (let i = 0; i < b2; i++) {
      const blk = dataCw.slice(offset, offset + d2);
      offset += d2;
      dataBlocks.push(blk);
      ecBlocks.push(rsRemainder(blk, ecPerBlock));
    }

    // Interleave data and EC codewords
    const finalCw = [];
    const maxDataLen = Math.max(d1, d2);
    for (let i = 0; i < maxDataLen; i++) {
      for (const blk of dataBlocks) if (i < blk.length) finalCw.push(blk[i]);
    }
    for (let i = 0; i < ecPerBlock; i++) {
      for (const blk of ecBlocks) finalCw.push(blk[i]);
    }

    const size = version * 4 + 17;
    const modules = Array.from({ length: size }, () => new Uint8Array(size));
    const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

    const setFunc = (r, c, dark) => {
      if (r >= 0 && r < size && c >= 0 && c < size) {
        modules[r][c] = dark ? 1 : 0;
        isFunc[r][c] = 1;
      }
    };

    // Finder patterns + separators
    const drawFinder = (r0, c0) => {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const r = r0 + dr, c = c0 + dc;
          if (r < 0 || r >= size || c < 0 || c >= size) continue;
          const dark =
            (dr >= 0 && dr <= 6 && (dc === 0 || dc === 6)) ||
            (dc >= 0 && dc <= 6 && (dr === 0 || dr === 6)) ||
            (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
          setFunc(r, c, dark);
        }
      }
    };
    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
      setFunc(6, i, i % 2 === 0);
      setFunc(i, 6, i % 2 === 0);
    }

    // Alignment patterns
    const pos = ALIGN_POS[version];
    for (const r0 of pos) {
      for (const c0 of pos) {
        if ((r0 === 6 && c0 === 6) || (r0 === 6 && c0 === size - 7) || (r0 === size - 7 && c0 === 6)) continue;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
            setFunc(r0 + dr, c0 + dc, dark);
          }
        }
      }
    }

    // Reserve format info + dark module
    for (let i = 0; i <= 8; i++) {
      if (i !== 6) { setFunc(8, i, false); setFunc(i, 8, false); }
    }
    for (let i = 0; i < 8; i++) setFunc(8, size - 1 - i, false);
    for (let i = 0; i < 7; i++) setFunc(size - 1 - i, 8, false);
    setFunc(size - 8, 8, true);

    // Version info for v >= 7
    if (version >= 7) {
      let rem = version;
      for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
      const vBits = (version << 12) | rem;
      for (let i = 0; i < 18; i++) {
        const dark = ((vBits >>> i) & 1) === 1;
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        setFunc(a, b, dark);
        setFunc(b, a, dark);
      }
    }

    // Place data bits with mask 0 ((r + c) % 2 === 0)
    let bitIdx = 0;
    const totalBits = finalCw.length * 8;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      const upward = ((right + 1) & 2) === 0;
      for (let vert = 0; vert < size; vert++) {
        const r = upward ? size - 1 - vert : vert;
        for (let j = 0; j < 2; j++) {
          const c = right - j;
          if (!isFunc[r][c]) {
            let dark = false;
            if (bitIdx < totalBits) {
              dark = ((finalCw[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) === 1;
              bitIdx++;
            }
            if ((r + c) % 2 === 0) dark = !dark;
            modules[r][c] = dark ? 1 : 0;
          }
        }
      }
    }

    // Format bits for ECC Level L (01) + Mask 0 (000) -> data = 01000 (8)
    const fmtData = (0b01 << 3) | 0;
    let fmtRem = fmtData;
    for (let i = 0; i < 10; i++) fmtRem = (fmtRem << 1) ^ ((fmtRem >>> 9) * 0x537);
    const fmtBits = ((fmtData << 10) | fmtRem) ^ 0x5412;

    // setFunc(row, col). Placement per ISO/IEC 18004 section 7.9 (bit 0 = least significant bit of fmtBits).
    const fmtBit = (i) => ((fmtBits >>> i) & 1) === 1;
    // Copy 1, around the top-left finder: bits 0-5 down column 8, then 6,7,8 at the corner, then 9-14 along row 8.
    for (let i = 0; i <= 5; i++) setFunc(i, 8, fmtBit(i));
    setFunc(7, 8, fmtBit(6));
    setFunc(8, 8, fmtBit(7));
    setFunc(8, 7, fmtBit(8));
    for (let i = 9; i < 15; i++) setFunc(8, 14 - i, fmtBit(i));
    // Copy 2: bits 0-7 along row 8 from the right edge, bits 8-14 down column 8 from the bottom.
    for (let i = 0; i < 8; i++) setFunc(8, size - 1 - i, fmtBit(i));
    for (let i = 8; i < 15; i++) setFunc(size - 15 + i, 8, fmtBit(i));
    setFunc(size - 8, 8, true); // always-dark module

    return modules;
  }

  /**
   * Renders the QR as SVG. The pairing payload is dense (QR version ~10, 57x57 modules), so it is drawn large and at a
   * whole number of screen pixels per module: fractional scaling blurs module edges and makes phone cameras fail.
   */
  function renderQrSvg(text, quietZone = 4, targetPx = 440) {
    const matrix = encodeQrMatrix(text);
    const n = matrix.length;
    const dim = n + quietZone * 2;
    const px = Math.max(4, Math.floor(targetPx / dim)) * dim;
    let paths = '';
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (matrix[r][c]) {
          paths += `M${c + quietZone},${r + quietZone}h1v1h-1z`;
        }
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${px}" height="${px}" shape-rendering="crispEdges"><rect width="${dim}" height="${dim}" fill="#ffffff"/><path d="${paths}" fill="#000000"/></svg>`;
  }

  global.FreeReinQr = { renderQrSvg };
})(window);


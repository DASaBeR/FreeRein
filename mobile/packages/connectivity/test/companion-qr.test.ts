import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import jsQR from 'jsqr';
import {describe, expect, it} from 'vitest';
import {repoRoot} from './helpers';

/**
 * Regression guard for the PC Companion dashboard QR (src/FreeRein.Companion/wwwroot/qr.js).
 * A transposed format-information placement once produced QR codes that no phone camera could read at ANY size,
 * so this test decodes the real generated SVG with an independent decoder (jsQR).
 */
interface QrApi {
  renderQrSvg(text: string, quietZone?: number, targetPx?: number): string;
}

function loadGenerator(): QrApi {
  const source = readFileSync(join(repoRoot, 'src', 'FreeRein.Companion', 'wwwroot', 'qr.js'), 'utf8');
  const fakeWindow: {FreeReinQr?: QrApi} = {};
  new Function('window', source)(fakeWindow);
  if (!fakeWindow.FreeReinQr) {
    throw new Error('qr.js did not register window.FreeReinQr');
  }
  return fakeWindow.FreeReinQr;
}

function decodeSvg(svg: string): {text: string | null; pxPerModule: number} {
  const widthPx = Number(/width="(\d+)"/.exec(svg)?.[1]);
  const modules = Number(/viewBox="0 0 (\d+)/.exec(svg)?.[1]);
  const scale = widthPx / modules;
  const pixels = new Uint8ClampedArray(widthPx * widthPx * 4).fill(255);
  for (const m of svg.matchAll(/M(\d+),(\d+)h1v1h-1z/g)) {
    const x0 = Number(m[1]) * scale;
    const y0 = Number(m[2]) * scale;
    for (let y = y0; y < y0 + scale; y++) {
      for (let x = x0; x < x0 + scale; x++) {
        const i = (y * widthPx + x) * 4;
        pixels[i] = pixels[i + 1] = pixels[i + 2] = 0;
      }
    }
  }
  return {text: jsQR(pixels, widthPx, widthPx)?.data ?? null, pxPerModule: scale};
}

const ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_&=:/?.,';
const payload = (len: number): string =>
  Array.from({length: len}, (_, k) => ALPHABET[(k * 13 + len) % ALPHABET.length]).join('');

describe('Companion dashboard QR generator', () => {
  const qr = loadGenerator();

  it('produces scannable codes for every payload size from version 1 up to version 15', () => {
    const failures: number[] = [];
    for (let len = 1; len <= 520; len += 3) {
      if (decodeSvg(qr.renderQrSvg(payload(len))).text !== payload(len)) {
        failures.push(len);
      }
    }
    expect(failures).toEqual([]);
  });

  it('decodes a realistic pairing link (about 250 bytes, dense QR)', () => {
    const uri =
      'freerein://pair?v=1&pc=FE5KIEOO6I2ZMMCVKPID6EXMZ7&pk=whN0SDDBXo2Ekd-jrJC7RM_qtVzQBzAAAAAAAAAAAAA' +
      '&sk=SmXL1YrVhG9MpO6u7YOCLQf8NeNZ-wAAAAAAAAAAAAA&s=fXJx8F220LZMpoq1dpvwOOeMEBQa79AAAAAAAAAAAAA' +
      '&exp=1796557981&lan=192.168.1.2:47398,10.1.180.98:47398';
    expect(decodeSvg(qr.renderQrSvg(uri)).text).toBe(uri);
  });

  it('draws a dense code large, at a whole number of pixels per module (no blurry fractional scaling)', () => {
    const {pxPerModule} = decodeSvg(qr.renderQrSvg(payload(250)));
    expect(Number.isInteger(pxPerModule)).toBe(true);
    expect(pxPerModule).toBeGreaterThanOrEqual(5);
  });
});

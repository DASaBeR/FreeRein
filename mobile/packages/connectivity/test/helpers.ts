import {readFileSync} from 'node:fs';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
export const repoRoot = join(here, '..', '..', '..', '..');

export const fromHex = (h: string): Uint8Array => Uint8Array.from(Buffer.from(h, 'hex'));
export const toHex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
export const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
export const ascii = (b: Uint8Array): string => String.fromCharCode(...b);

export interface Vectors {
  defaultMaxFrameBytes: number;
  valid: {name: string; header: Record<string, unknown>; canonicalHeader: string; bodyHex: string; frameHex: string}[];
  invalid: {name: string; frameHex: string; error: string}[];
  associatedData: {name: string; header: Record<string, unknown>; adHex: string}[];
  limit: {header: Record<string, unknown>; bodyLength: number; frameLength: number; frameSha256Hex: string};
  inner: {
    valid: {name: string; receiver: 'pc' | 'mobile'; json: string}[];
    invalid: {name: string; receiver: 'pc' | 'mobile'; json: string; jsonHex?: string; error: string; dotnetOnly?: string}[];
  };
}
export const vectors: Vectors = JSON.parse(readFileSync(join(repoRoot, 'tests', 'vectors', 'frame-vectors-v1.json'), 'utf8'));

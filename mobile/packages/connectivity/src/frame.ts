import {DEFAULT_MAX_FRAME_BYTES, HARD_MAX_FRAME_BYTES, LENGTH_PREFIX_BYTES, MAX_HEADER_BYTES} from './constants';
import {fail, ok, ProtocolErrorCode as Code, type Result} from './errors';
import {encodeHeader, parseHeader, validateHeader, type OuterHeader} from './header';

/** A decoded frame. `headerBytes` and `body` are views into the decoded buffer. */
export interface Frame {
  readonly header: OuterHeader;
  /**
   * The exact header bytes as received, in canonical form. They include `src`, which the Relay rewrites, so they are NOT the
   * associated data: use `associatedData(header)`.
   */
  readonly headerBytes: Uint8Array;
  readonly body: Uint8Array;
}

function checkMax(maxFrameBytes: number): number {
  if (!Number.isInteger(maxFrameBytes) || maxFrameBytes < LENGTH_PREFIX_BYTES + 1 || maxFrameBytes > HARD_MAX_FRAME_BYTES) {
    throw new RangeError(`maxFrameBytes must be an integer between ${LENGTH_PREFIX_BYTES + 1} and ${HARD_MAX_FRAME_BYTES}`);
  }
  return maxFrameBytes;
}

/** Encodes `u16 BE hdrLen | canonical header JSON | body`. Fails when the header is invalid or the frame would exceed the limit. */
export function encodeFrame(header: OuterHeader, body: Uint8Array, maxFrameBytes: number = DEFAULT_MAX_FRAME_BYTES): Result<Uint8Array> {
  const max = checkMax(maxFrameBytes);
  const invalid = validateHeader(header);
  if (invalid) return fail(invalid.code, invalid.detail);
  const headerBytes = encodeHeader(header);
  if (headerBytes.length > MAX_HEADER_BYTES) return fail(Code.MalformedFrame, 'header exceeds the maximum header size');
  const total = LENGTH_PREFIX_BYTES + headerBytes.length + body.length;
  if (total > max) return fail(Code.FrameTooLarge, 'frame exceeds the maximum frame size');
  const out = new Uint8Array(total);
  out[0] = (headerBytes.length >> 8) & 0xff;
  out[1] = headerBytes.length & 0xff;
  out.set(headerBytes, LENGTH_PREFIX_BYTES);
  out.set(body, LENGTH_PREFIX_BYTES + headerBytes.length);
  return ok(out);
}

/** Decodes and validates a frame. Strict and fail-closed: see the .NET FrameCodec for the full rule list. */
export function decodeFrame(bytes: Uint8Array, maxFrameBytes: number = DEFAULT_MAX_FRAME_BYTES): Result<Frame> {
  const max = checkMax(maxFrameBytes);
  if (bytes.length > max) return fail(Code.FrameTooLarge, 'frame exceeds the maximum frame size');
  if (bytes.length < LENGTH_PREFIX_BYTES) return fail(Code.MalformedFrame, 'frame shorter than the length prefix');
  const headerLength = (bytes[0]! << 8) | bytes[1]!;
  if (headerLength === 0) return fail(Code.MalformedFrame, 'empty header');
  if (headerLength > MAX_HEADER_BYTES) return fail(Code.MalformedFrame, 'header length exceeds the maximum header size');
  if (LENGTH_PREFIX_BYTES + headerLength > bytes.length) return fail(Code.MalformedFrame, 'frame shorter than its header length');
  const headerBytes = bytes.subarray(LENGTH_PREFIX_BYTES, LENGTH_PREFIX_BYTES + headerLength);
  const parsed = parseHeader(headerBytes);
  if (!parsed.ok) return parsed;
  return ok({header: parsed.value, headerBytes, body: bytes.subarray(LENGTH_PREFIX_BYTES + headerLength)});
}

/** Error codes that can cross the wire or that the codec reports locally. The value is the wire name. Mirrors ProtocolErrorCode.cs. */
export const ProtocolErrorCode = {
  MalformedFrame: 'MALFORMED_FRAME',
  FrameTooLarge: 'FRAME_TOO_LARGE',
  ProtocolVersion: 'PROTOCOL_VERSION',
  UnsupportedKind: 'UNSUPPORTED_KIND',
  InvalidMessage: 'INVALID_MESSAGE',
  NotAuthorized: 'NOT_AUTHORIZED',
  NoRoute: 'NO_ROUTE',
  RateLimited: 'RATE_LIMITED',
  BackpressureTimeout: 'BACKPRESSURE_TIMEOUT',
  DecryptFailed: 'DECRYPT_FAILED',
  AuthFailed: 'AUTH_FAILED',
  ResumeGap: 'RESUME_GAP',
  Superseded: 'SUPERSEDED',
  DeviceRevoked: 'DEVICE_REVOKED',
  PairingExpired: 'PAIRING_EXPIRED',
} as const;
export type ProtocolErrorCode = (typeof ProtocolErrorCode)[keyof typeof ProtocolErrorCode];

/** A protocol failure: a code and a constant description. The description never contains peer-supplied content. */
export interface ProtocolError {
  readonly code: ProtocolErrorCode;
  readonly detail: string;
}

export type Result<T> = {readonly ok: true; readonly value: T} | {readonly ok: false; readonly error: ProtocolError};

export const ok = <T>(value: T): Result<T> => ({ok: true, value});
export const fail = (code: ProtocolErrorCode, detail: string): {ok: false; error: ProtocolError} => ({ok: false, error: {code, detail}});

/** Parses a wire name. Unknown names return undefined (a peer may send codes added in a later minor version). */
export function parseErrorCode(wire: string): ProtocolErrorCode | undefined {
  return (Object.values(ProtocolErrorCode) as string[]).includes(wire) ? (wire as ProtocolErrorCode) : undefined;
}

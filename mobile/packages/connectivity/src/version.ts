import {MAJOR_VERSION} from './constants';
import {fail, ok, ProtocolErrorCode as Code, type Result} from './errors';

export const isSupportedMajor = (major: number): boolean => major === MAJOR_VERSION;

/**
 * Negotiates the minor version (protocol doc section 8): both sides use min(local, remote), and a peer whose minor version is
 * below the locally configured minimum is refused (no silent downgrade).
 */
export function negotiateMinor(localMinor: number, localMinimumMinor: number, remoteMinor: number): Result<number> {
  if (!Number.isInteger(localMinor) || !Number.isInteger(localMinimumMinor) || localMinor < 0 || localMinimumMinor < 0 || localMinimumMinor > localMinor) {
    throw new RangeError('minimum minor must be an integer between 0 and the local minor version');
  }
  if (!Number.isInteger(remoteMinor) || remoteMinor < 0) return fail(Code.InvalidMessage, 'invalid minor version');
  if (remoteMinor < localMinimumMinor) return fail(Code.ProtocolVersion, 'peer minor version is below the configured minimum');
  return ok(Math.min(localMinor, remoteMinor));
}

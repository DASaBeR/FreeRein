import {nobleCrypto, type NoiseCrypto} from '@freerein/connectivity';

/**
 * Browser NoiseCrypto provider: the audited pure-JavaScript @noble implementation (the same one the official and interop
 * vectors run against), with randomness from `crypto.getRandomValues`. Keys stay synchronous by decision D11-1.
 */
export function createNativeNoiseCrypto(): NoiseCrypto {
  if (!globalThis.crypto?.getRandomValues || !globalThis.isSecureContext) {
    throw new Error('FreeRein needs a secure (https) page with Web Crypto.');
  }
  return nobleCrypto;
}

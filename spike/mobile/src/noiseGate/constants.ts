/** Fixed limits and version numbers of connectivity protocol v1 (docs/protocol/connectivity-protocol.md). Mirrors ProtocolConstants.cs. */
export const MAJOR_VERSION = 1;
/** Highest minor version this implementation speaks. Negotiated in `hello`. */
export const MINOR_VERSION = 0;
/** Size of the big-endian header length prefix. */
export const LENGTH_PREFIX_BYTES = 2;
/** Maximum size of the outer header JSON. */
export const MAX_HEADER_BYTES = 1024;
/** Default maximum size of a whole frame (ADR-012 amendment: small frames for slow links). */
export const DEFAULT_MAX_FRAME_BYTES = 64 * 1024;
/** Ceiling that no configuration may exceed. */
export const HARD_MAX_FRAME_BYTES = 256 * 1024;
/** Largest encoded inner message: the Noise transport plaintext limit (65,535 minus the 16-byte tag). Mirrors MaxInnerMessageBytes. */
export const MAX_INNER_MESSAGE_BYTES = 65535 - 16;
/** Exact length of the message ID: 96 random bits as unpadded base64url. */
export const MESSAGE_ID_LENGTH = 16;
/** Maximum length of destination, source and channel identifiers. */
export const MAX_IDENTIFIER_LENGTH = 64;

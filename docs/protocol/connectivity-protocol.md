# FreeRein Connectivity Protocol, Version 1 (Draft)

**Status:** Proposed · **Last updated:** 2026-12-04 (Phase 1A codec implemented)

**Existing:** since Phase 1A the frame codec, outer header, inner message envelope, kind allowlist, body schema and version negotiation exist in `src/FreeRein.Connectivity.Protocol` (.NET) and `mobile/packages/connectivity` (TypeScript). Both pass the shared vectors in `tests/vectors/frame-vectors-v1.json`. Nothing cryptographic exists yet (Phase 1B). Where 1A had to fix something this draft left open, the text below says **(1A)** and the choice is listed in section 12 for confirmation. This draft is normative for the Phase 1 implementation once accepted. The AD byte layout is finalized together with the Noise interop vectors (ADR-003).

## 1. Layers

```
WebSocket binary message
 └─ Frame = OuterHeader (relay-visible) + Body
     └─ Body = Noise handshake message | Noise transport ciphertext | Relay control
         └─ (decrypted) InnerMessage JSON: seq, ts, kind, body
```

In direct modes (A/B), the outer header is still present, so that both modes share one code path. Its routing fields are simply not used.

## 2. Frame format

Each WebSocket binary message carries exactly one frame:

```
+--------+----------------+------------------+
| u16 BE | OuterHeader    | Body             |
| hdrLen | UTF-8 JSON     | bytes            |
+--------+----------------+------------------+
```

- `hdrLen` is 1 to 1024. Zero, or a value larger than the rest of the frame, is `MALFORMED_FRAME`.
- The whole frame is ≤ `MaxFrameBytes`. **(1A)** The default is **64 KiB** (the ADR-012 amendment: small frames so that control traffic can interleave with bulk transfers on slow links), and no configuration may exceed a hard ceiling of 256 KiB (the earlier default). Larger frames close the connection with `FRAME_TOO_LARGE`. Larger payloads must be chunked by a higher layer; the chunking format is not defined yet (section 12).
- **(1A) The header is canonical.** It is ASCII only, with the fields in the fixed order `v, t, dst, src, ch, id`, no whitespace, absent fields omitted, and no string escapes. Example: `{"v":1,"t":"d","dst":"PC1","ch":"ch-1","id":"AAAAAAAAAAAAAAAA"}`. A receiver accepts **only** the canonical encoding of a valid header and rejects everything else (duplicate keys, unknown fields, reordered fields, whitespace, escapes, non-ASCII, nesting, trailing bytes). One header therefore has exactly one byte encoding, which keeps both implementations byte-identical and makes the header bytes usable as associated data. A Relay that rewrites `src` must re-encode canonically. The one exception to "reject" is the version: a well-formed header with `v` ≠ 1 is reported as `PROTOCOL_VERSION` even if its other fields differ. **(1B)** "Well-formed" means the following; anything else is `MALFORMED_FRAME`, never `PROTOCOL_VERSION`:
  - a flat JSON object of printable ASCII;
  - no backslash anywhere, so no key or value is ever unescaped;
  - no duplicate key, known or unknown;
  - `v` is an integer in the JavaScript safe range ±(2^53−1).

  Both implementations follow these rules, and the shared vectors cover them.

### 2.1 OuterHeader

| Field | Type | Visible to Relay | Notes |
|-------|------|------------------|-------|
| `v` | int | yes | Protocol major version (1). Required. |
| `t` | string | yes | `hs` (handshake), `d` (data), `c` (relay control), `p` (ping). Required. Case sensitive. |
| `dst` | string | yes | Destination device ID or rendezvous ID (Mode C). Optional; unused in direct modes. |
| `src` | string | yes | **Set by the Relay** from the authenticated connection. Ignored if sent by a client. The codec parses it and gives it no meaning; the Relay must overwrite it. Optional. |
| `ch` | string | yes | Opaque random channel ID (the Noise session ID). **(1A)** Required for `hs` and `d` frames. |
| `id` | string | yes | Random 96-bit message ID (for relay-level diagnostics and dedupe). **(1A)** Exactly 16 unpadded base64url characters. Required for `hs` and `d` frames. |

**(1A) Identifier alphabet.** `dst`, `src` and `ch` are 1 to 64 characters from `A-Z a-z 0-9 _ -`. That covers base32 device IDs and base64url values and needs no JSON escaping. Any other character is `MALFORMED_FRAME`.

The outer header contains **nothing derived from application content**. Agent names, project names, and message kinds are all inside the ciphertext.

## 3. Handshake

| Situation | Pattern | Initiator |
|-----------|---------|-----------|
| First pairing | `Noise_XXpsk3_25519_ChaChaPoly_SHA256` | Mobile |
| Reconnect (paired) | `Noise_KK_25519_ChaChaPoly_SHA256` | Mobile (the PC may initiate in Relay mode for push-style events) |

**(1B)** The hash is **SHA-256** (ADR-003, Phase 1B outcome). Noise revision 34. Only these two suites exist; there is no negotiation of patterns or ciphers.

**Prologue (1B):**

```
ASCII("FreeRein/1") ‖ 0x00 ‖ ASCII(mode)        mode = "direct" (LAN or private network) | "relay"
```

Both sides compute the prologue themselves. A mismatch (cross-mode replay) makes the handshake fail. The pattern and suite are bound by the Noise protocol name itself. The minor version is negotiated in the authenticated `hello` (section 8), where an attacker cannot change it. The older draft, which also carried the major and minimum minor version, the pattern name and a separate `lan` mode, is superseded. Hex: `FreeRein/1\0direct` = `467265655265696e2f3100646972656374`.

**Handshake payloads (1B):**

- All handshake payloads are **empty**, except XXpsk3 message 3 (Mobile → PC), which carries the Mobile's pairing data (pairing doc section 3). That is the first message that is both encrypted and authenticated to the PC.
- A receiver rejects a non-empty payload where this rule requires an empty one. This is enforced by the layer above the Noise library (Phase 2).
- Why: XXpsk3 message 1 is readable by anyone, because its key comes from the ephemeral alone. KK message 1 can be replayed. XXpsk3 message 2 goes to a peer that has not proven anything yet.
- Version and features: exchanged in `hello` / `hello.ack` as the first transport messages.
- The XXpsk3 initiator (the Mobile) pins the PC's static key from the QR code. It compares the decrypted key in message 2 in constant time and aborts at once on a mismatch.
- Any Diffie-Hellman result of all zeros (a low-order key) aborts the handshake.
- Handshake messages are at most 65,535 bytes.

**Timeouts:**

- Transport connect: 3 to 5 s (ADR-013; the implementation defaults to 4 s) so a filtered endpoint fails fast.
- Full handshake: 10 s. A responder that sees no handshake message within 5 s of the transport opening closes it.
- Pre-handshake connections per source IP: limit 10, rate 1 per second (configurable). **(2A)** A native IPv6 source counts per /64, an IPv4-mapped address counts as its IPv4 address, and at most 256 pre-handshake connections are open in total (refused without spending the source's token).
- **(2A)** A TCP connection that does not deliver its HTTP upgrade request within the handshake timeout is dropped by the listener, before any WebSocket limit applies. The listener sends no `Server` header.

## 4. Transport (data) phase

- Every `d` frame body is one Noise transport message: `ENCRYPT(k, n, ad, plaintext)`.
  - **(1B) AD** is the canonical encoding (section 2) of the frame's outer header **with `src` omitted**. Both sides compute it from the header they send or parse, never from the received header bytes, because those include `src`. The functions are `FrameCodec.EncodeAssociatedData` (.NET) and `associatedData` (TypeScript), with shared vectors in `tests/vectors/frame-vectors-v1.json`.
  - Binding the outer header as associated data means a Relay that tampers with `t`, `ch`, `dst` or `id` causes decryption to fail.
  - `src` is excluded from AD because the Relay rewrites it. It is checked against the expected peer instead.
  - **(1B) Size.** A Noise message is at most 65,535 bytes, so a `d` or `hs` body is at most 65,535 bytes whatever `MaxFrameBytes` allows, and a transport plaintext at most 65,519 bytes. With the 64 KiB default frame, the real limit is a little lower: 65,536 minus 2 minus the header length.
- The nonce is implicit (a counter), so delivery must be **in order and lossless**. Any decryption failure closes the channel with `DECRYPT_FAILED`. There is no retry on the same keys.
- **Rekey:** each side calls Noise `Rekey()` on its send CipherState after 10,000 messages or 30 minutes. The new key is signalled by an inner `rekey` message whose ciphertext uses the old key. **(1B)** The sender calls `Rekey()` right after sending `rekey`. The receiver calls it right after decrypting `rekey`. Both switch at the same message boundary, and a missed `rekey` makes the next message fail with `DECRYPT_FAILED`.
- **Replay protection:** inherent from the implicit nonces within a session. Across sessions, a new handshake means new keys, and the application-level `seq` dedupe window handles resumed streams.

## 5. Inner message

```json
{
  "seq": 1842,
  "ts": 1764748800123,
  "kind": "agent.stream",
  "corr": "c-7f3a",
  "body": { }
}
```

| Field | Notes |
|-------|-------|
| `seq` | u64, monotonically increasing per direction, per pair (survives reconnects). Used for acks, resume, and dedupe. **(1A)** v1 restricts it to 0 to 2^53−1 so JSON numbers stay exact in TypeScript; anything else is `INVALID_MESSAGE`. |
| `ts` | Sender's clock, in ms. Informational. Skew tolerance ±5 min. Not used for security. **(1A)** An integer from 0 to 2^53−1. |
| `kind` | Allowlisted message kind (§6). Unknown kinds get `error{UNSUPPORTED_KIND}` and are never executed. |
| `corr` | Correlation ID for request/response pairs. **(1A)** Optional; 1 to 64 characters from the identifier alphabet. `null` is rejected. |
| `body` | Kind-specific, schema-validated: strict types, max string lengths, no unknown required fields. **(1A)** Always a JSON object. |

**(1A) Validation rules.** Duplicate keys at any level are rejected (the .NET side; `JSON.parse` cannot report them, see section 13). Unknown envelope and body fields are ignored (new optional fields are minor-version changes). Nesting deeper than 16 levels, arrays over 256 items, property names over 256 bytes and strings over their cap (counted in UTF-8 bytes, 64 KiB unless the schema says otherwise) are rejected. A syntax, UTF-8, depth or surrogate error is `MALFORMED_FRAME`; a rule violation is `INVALID_MESSAGE`; an unknown kind, or a kind that may not be received by this role, is `UNSUPPORTED_KIND`. Error descriptions are constant text and never echo peer content.

## 6. Message kinds (v1)

| Kind | Direction | Purpose |
|------|-----------|---------|
| `hello` / `hello.ack` | both | Post-handshake capabilities, minor version, resume cursor |
| `ping` / `pong` | both | Application heartbeat |
| `ack` | both | Cumulative ack: `{upTo: seq}` |
| `credit` | both | Flow-control credits per stream: `{stream, bytes}` |
| `rekey` | both | Signals a send-key rekey |
| `resume` | M→P | `{lastSeqReceived}`. Asks the PC to replay buffered messages after that point. |
| `agent.list` / `agent.list.result` | M→P / P→M | Available agents and sessions |
| `agent.start` | M→P | `{agent, projectId, options}`. Checked against policy. |
| `agent.stop` | M→P | `{sessionId}` |
| `agent.prompt` | M→P | `{sessionId, text, attachments?}` |
| `agent.response` | P→M | Final response or result |
| `agent.stream` | P→M | Chunked output: `{sessionId, stream, chunk, eof}` |
| `agent.lifecycle` | P→M | started / idle / busy / exited / crashed |
| `permission.request` | P→M | A native agent permission prompt, forwarded verbatim (structured) |
| `permission.decision` | M→P | `{requestId, decision: allow|deny, scope}`. Never auto-generated. |
| `session.status` | P→M | Session list, states |
| `session.read` | M→P | Fetch buffered output range |
| `project.list` | M→P | Projects allowed by pair policy |
| `claude.away` | M→P | `{away?}`. Turns forwarding of Claude Code questions and approvals to the user's devices on or off; without `away` it only asks for the state. Needs `maySendPrompts`. The PC answers on `agent.response` with `{type: "claude_away", away, waitMinutes}`, and sends that again on connect and whenever the state changes (Phase 11C-5). |
| `pair.confirm` | both | Pairing completion (pairing session only) |
| `identity.rotate` | both | Key rotation statement |
| `error` | both | `{code, corr?, retryable}` |

**(1A) Machine-readable schema.** The kind allowlist, the direction of each kind (`m2p`, `p2m` or `both`) and the body fields are in `src/FreeRein.Connectivity.Protocol/schema/inner-message-v1.json`. The .NET project embeds it, and `mobile/packages/connectivity` holds a copy (`npm run sync-schema`; a test fails if the copies differ). Required fields are those this table lists without a question mark. Kinds marked `"specified": false` (`agent.list.result`, `agent.response`, `session.status`, `session.read`, `pair.confirm`, `identity.rotate`) have no body layout in this document yet, so only "body is an object" and the generic limits apply. This table lists **no response kind for `project.list`**; none was invented.

The protocol has **no** shell-exec, file-read, file-write, or port-forward kind. The PC Companion maps each kind to a typed handler. Handlers enforce the pair policy (ADR-010) and write audit entries.

## 7. Relay control messages (`t = "c"`, not E2E-encrypted, Relay-terminated)

| Message | Direction | Purpose |
|---------|-----------|---------|
| `auth.challenge` | R→D | `{nonce, relayOrigin, ts}` |
| `auth.response` | D→R | `{deviceId, sig}`, signed per ADR-007 |
| `auth.ok` / `auth.fail` | R→D | Result. Failure closes the connection. |
| `enroll` | D→R | `{invite, ed25519Pub, x25519Pub}`. One-time. |
| `rendezvous.open` | PC→R | `{rv, exp}`. Signed. Single use. |
| `grant.create` | D→R | Two signed pair statements |
| `grant.revoke` | D→R | Signed revoke |
| `presence` | R→D | Whether a granted peer is online or offline. Only for granted peers. |
| `error` | R→D | `{code}`: `NOT_AUTHORIZED`, `NO_ROUTE`, `RATE_LIMITED`, `FRAME_TOO_LARGE`, `BACKPRESSURE_TIMEOUT`, `PROTOCOL_VERSION`, `MALFORMED_FRAME` (1A) |

Before `auth.ok`, the Relay accepts only `auth.response` and `enroll`. Anything else closes the connection.

## 8. Versioning

- `v` (major) in the outer header: the Relay and peers reject unknown majors with `PROTOCOL_VERSION`. Clients show "update required".
- Minor version: negotiated in `hello`. Both sides use `min(local, remote)`. Each side has a configurable minimum minor, and refuses (and diagnoses) a peer below it. No silent downgrade below the minimum.
- New message kinds and optional body fields are minor-version changes. Changes to the frame format, handshake, or AD are major-version changes.
- Backward compatibility: the PC Companion supports the current major and the previous minor versions for at least one release cycle. This is documented in the release notes.

## 9. Lifecycle and reliability

| Mechanism | Default |
|-----------|---------|
| Heartbeat | Inner `ping` every 15 s when idle. Peer considered dead after 45 s without any frame. |
| Relay ↔ device keepalive | WebSocket ping every 20 s |
| Reconnect backoff | Exponential: 0.5 s, doubling to a 30 s cap, ±20 % jitter, reset after 60 s stable |
| Network change (Mobile) | Immediate reconnect attempt on OS connectivity change, re-running endpoint selection |
| Resume | The PC keeps an output ring buffer per pair (bounded: 2 MiB or 5 min). The Mobile sends `resume{lastSeqReceived}`. If the gap is outside the buffer, the PC sends `error{RESUME_GAP}` and the Mobile refreshes the session status. |
| Duplicate connections | The newest authenticated session for a (pair, device) pair wins. The older one is closed with `SUPERSEDED`. |
| Acks | Cumulative `ack` at least every 32 messages or 1 s. Required for `agent.prompt`, `agent.start`, `permission.decision` (the sender retries after reconnect if not acked; handlers are idempotent by `seq`). |
| Cancellation | All async APIs take a `CancellationToken`. Closing a channel cancels pending sends. |

## 10. Limits and backpressure

| Limit | Default | Enforced by |
|-------|---------|-------------|
| Max frame | 64 KiB default, 256 KiB hard ceiling **(1A, ADR-012 amendment)** | all |
| Max inner string field | 32 KiB, including prompt text and stream chunks **(decided 2026-12-04)** | PC, Mobile |
| Max encoded inner message | 65,519 bytes, one Noise transport message **(decided 2026-12-04)** | PC, Mobile |
| Max properties per JSON object | 1,024 **(decided 2026-12-04)** | PC, Mobile |
| Send queue per connection | 64 frames / 4 MiB | all |
| Stream credits | 256 KiB initial per stream; `credit` replenishes | PC (sender), Mobile (grantor) |
| Relay per-device rate | 200 frames/s, 4 MiB/s burst (configurable) | Relay |
| Relay connections per device | 2 | Relay |
| Relay handshake frames per rendezvous | 6 | Relay |

When credits are exhausted, the PC buffers agent output in its bounded ring buffer and coalesces it. If the ring overflows, the oldest output is dropped and marked with a `gap` marker in the stream. Memory never grows without bound.

**Wire error codes (1A).** `MALFORMED_FRAME` (a frame or message is structurally invalid) and `INVALID_MESSAGE` (the envelope or body violates the schema) are new; the other codes (`FRAME_TOO_LARGE`, `PROTOCOL_VERSION`, `UNSUPPORTED_KIND`, `DECRYPT_FAILED`, `SUPERSEDED`, `RESUME_GAP`, and so on) are those used elsewhere in this document. The wire name is the code in upper snake case.

## 11. Error codes → user diagnostics

| Code | User-facing message (no internals or secrets) |
|------|------------------------------------------|
| `CONNECT_TIMEOUT` (LAN/direct) | "Your PC didn't respond. Check that it's on and FreeRein is running." |
| `NO_ROUTE` | "No network route to your PC. Your VPN may block device-to-device traffic. Try the Relay." |
| `RELAY_UNREACHABLE` | "Can't reach your Relay server. Check the address and that it's running." |
| `PEER_OFFLINE` | "Your PC is offline on the Relay." |
| `AUTH_FAILED` / `DECRYPT_FAILED` | "Secure connection failed. The device identity didn't match." |
| `PAIRING_EXPIRED` | "This pairing code has expired. Generate a new QR code on your PC." |
| `DEVICE_REVOKED` | "This device's access was revoked. Pair again from your PC." |
| `PROTOCOL_VERSION` | "Your PC and phone run incompatible versions. Update FreeRein." |
| `FIREWALL_SUSPECTED` | "Connection refused. The Windows Firewall may be blocking FreeRein." |
| `RATE_LIMITED` | "Too many attempts. Wait a moment and try again." |

Detailed diagnostics (endpoint attempted, state reached, error code) go to the local debug log, still without secrets.

## 12. Open questions

1. ~~The final Noise hash function~~ **Decided in 1B: SHA-256** (§3).
2. ~~Should the PC be allowed to initiate KK through the Relay (for example, after a PC restart while the Mobile waits)?~~ **Decided 2026-12-06: yes.**
3. ~~Should frame-size padding be added for metadata privacy (threat model §6)?~~ **Decided 2026-12-06: skip in v1** (defer as a later opt-in).
4. **(1A) Choices made in 1A, reviewed in 1B.** **(1B)** Confirmed: (a), with the AD now implemented and specified in §4, plus the stricter header rules in §2; (b); (c), with the Noise body cap in §4; (d); (e); (f). The original list: (a) the canonical-header rule and the exact bytes used as AEAD associated data (the header minus `src`, in canonical form, is the proposal; the AD construction itself is not implemented); (b) which header fields each frame type requires (`ch` and `id` for `hs` and `d`); (c) the 64 KiB default frame size; (d) the `seq` and `ts` range of 2^53−1; (e) the identifier alphabet and the 16-character `id`; (f) `permission.decision.scope` is a required string, and `error.code` is a free string so that codes added later still parse.
5. **Chunking. Decided 2026-12-04 (product owner): lower the caps for v1; chunking comes later.**
   - String caps are 32 KiB: the generic string cap, `agent.prompt.text` and `agent.stream.chunk`.
   - One inner message is one Noise transport message. The encoded inner message is limited to **65,519 bytes** (`MaxInnerMessageBytes`; `FRAME_TOO_LARGE`), enforced by both encoders and decoders. JSON escaping can grow a string up to six-fold, so the 32 KiB caps alone do not guarantee a fit.
   - With the 64 KiB default frame, the frame encoder is the final check: the room left is 65,536 minus 2 minus the header length, minus the 16-byte tag.
   - A message that does not fit is refused at the sender. The UI must say so, for example "prompt too long".
   - A chunk format is a later minor-version feature (Phase 5A).
6. **(1B review of the 1A schema) Decided 2026-12-04 (product owner):**
   - **Keep** `permission.request.requestId`. It is required, because `permission.decision` must refer to it, so the request is "forwarded verbatim" plus a `requestId`.
   - **Keep** `agent.prompt.attachments` `maxItems` 16.
   - The unused `limits.maxPromptBytes` is **replaced by** `limits.maxObjectProperties` = **1024**. The limit applies to every JSON object (envelope, body and nested values). It is checked with the nesting depth before the schema, so a violation is `MALFORMED_FRAME`.
   - Shared vectors cover both sides of each boundary: 1,024 and 1,025 properties; 32,768 and 32,769 bytes; an escaped message over 65,519 bytes.

## 13. Security limitations

- Outer header fields and frame sizes are visible to the Relay.
- `ts` comes from unauthenticated sender clocks and is used for display only.
- **(1A)** The TypeScript side cannot detect duplicate JSON keys or tell `1.0` / `1e2` from `1` in inner messages, because it uses `JSON.parse`. Inner messages arrive only from an already authenticated peer and are never parsed by the Relay, so there is no second parser to disagree with. The outer header does not have this gap: its parser is strict in both languages.
- The resume buffer holds plaintext output in PC memory for up to 5 minutes. It is never written to disk.
- **(1B)** On the phone, private keys live in JavaScript memory while in use. They are zeroed on `dispose()`, but the garbage collector may leave copies (ADR-003, Phase 1B outcome).

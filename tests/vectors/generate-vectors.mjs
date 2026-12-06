// Generates tests/vectors/frame-vectors-v1.json for the connectivity protocol (Phase 1A).
// Deliberately independent of both codecs: it builds bytes straight from docs/protocol/connectivity-protocol.md section 2 and the
// canonical header rules, so the .NET and the TypeScript codec are each checked against a third source.
// Usage:  node tests/vectors/generate-vectors.mjs
import {writeFileSync} from 'node:fs';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const hex = b => Buffer.from(b).toString('hex');
const ascii = s => Buffer.from(s, 'latin1');
const be16 = n => Buffer.from([(n >> 8) & 255, n & 255]);

/** Frame from raw header bytes and body: u16 BE length | header | body. */
const frame = (headerBytes, body = Buffer.alloc(0)) => Buffer.concat([be16(headerBytes.length), headerBytes, body]);

/** Canonical header: ASCII, fixed order v,t,dst,src,ch,id, no whitespace, absent fields omitted. */
const canon = h => {
  let s = `{"v":${h.v},"t":"${h.t}"`;
  for (const [k, f] of [['dst', 'dst'], ['src', 'src'], ['ch', 'ch'], ['id', 'id']]) if (h[f] !== undefined) s += `,"${k}":"${h[f]}"`;
  return s + '}';
};
const seq = n => Buffer.from(Array.from({length: n}, (_, i) => (i * 7 + 3) & 255));
const ID = 'AAAAAAAAAAAAAAAA'; // 16 base64url characters = 96 bits

const valid = [];
const addValid = (name, header, body) => {
  const h = canon(header);
  valid.push({name, header, canonicalHeader: h, bodyHex: hex(body), frameHex: hex(frame(ascii(h), body))});
};
addValid('handshake frame, direct mode (no dst/src)', {v: 1, t: 'hs', ch: 'Ch4nn3l_0001', id: ID}, seq(32));
addValid('data frame via relay (dst and src)', {v: 1, t: 'd', dst: 'PCDEVICEID234567ABCDEFGHIJ', src: 'MOBILEDEVICE234567ABCDEFGH', ch: 'sess-9f3a', id: 'q1w2e3r4t5y6u7i8'}, seq(100));
addValid('relay control frame without ch/id', {v: 1, t: 'c', dst: 'rv-2YhXaF2J'}, ascii('{"x":1}'));
addValid('ping frame, empty body', {v: 1, t: 'p'}, Buffer.alloc(0));
addValid('data frame with 64-character identifiers', {v: 1, t: 'd', dst: 'D'.repeat(64), src: 'S-'.repeat(32), ch: 'c_'.repeat(32), id: ID}, seq(16));
addValid('data frame, empty body', {v: 1, t: 'd', ch: 'x', id: ID}, Buffer.alloc(0));

const bigBody = n => Buffer.alloc(n, 0x41);
const maxBodyFor = (h, max) => max - 2 - canon(h).length;
const atLimitHeader = {v: 1, t: 'd', ch: 'x', id: ID};

const invalid = [];
const addInvalid = (name, bytes, error, extra = {}) => invalid.push({name, frameHex: hex(bytes), error, ...extra});
const okHdr = {v: 1, t: 'd', ch: 'x', id: ID};
const hdrFrame = (s, body = seq(8)) => frame(ascii(s), body);

addInvalid('empty input', Buffer.alloc(0), 'MALFORMED_FRAME');
addInvalid('one byte only', Buffer.from([0x00]), 'MALFORMED_FRAME');
addInvalid('header length zero', Buffer.concat([be16(0), seq(10)]), 'MALFORMED_FRAME');
addInvalid('header length 1025 (over the 1024 limit)', Buffer.concat([be16(1025), Buffer.alloc(1100, 0x20)]), 'MALFORMED_FRAME');
addInvalid('header length larger than the frame', Buffer.concat([be16(200), ascii('{"v":1}')]), 'MALFORMED_FRAME');
addInvalid('header whitespace after colon', hdrFrame('{"v": 1,"t":"d","ch":"x","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('header fields out of canonical order', hdrFrame('{"t":"d","v":1,"ch":"x","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('header duplicate v', hdrFrame('{"v":1,"v":1,"t":"d","ch":"x","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('header unknown field', hdrFrame('{"v":1,"t":"d","ch":"x","id":"' + ID + '","x":"y"}'), 'MALFORMED_FRAME');
addInvalid('header with escaped character in a string', hdrFrame('{"v":1,"t":"d","ch":"\\u0078","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('header nested object value', hdrFrame('{"v":1,"t":"d","ch":{"a":1},"id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('header trailing comma', hdrFrame('{"v":1,"t":"d","ch":"x","id":"' + ID + '",}'), 'MALFORMED_FRAME');
addInvalid('header trailing garbage after the object', hdrFrame('{"v":1,"t":"d","ch":"x","id":"' + ID + '"}x'), 'MALFORMED_FRAME');
addInvalid('header is a JSON array', hdrFrame('[1]'), 'MALFORMED_FRAME');
addInvalid('header is not JSON', hdrFrame('not json'), 'MALFORMED_FRAME');
addInvalid('header contains a non-ASCII byte', frame(Buffer.concat([ascii('{"v":1,"t":"d","ch":"x'), Buffer.from([0xc3, 0xa9]), ascii('","id":"' + ID + '"}')]), seq(4)), 'MALFORMED_FRAME');
addInvalid('header contains a control byte (tab)', hdrFrame('{"v":1,"t":"d",\t"ch":"x","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('header v is a string', hdrFrame('{"v":"1","t":"d","ch":"x","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('header v is fractional', hdrFrame('{"v":1.5,"t":"d","ch":"x","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('header v missing', hdrFrame('{"t":"d","ch":"x","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('major version 2', hdrFrame('{"v":2,"t":"d","ch":"x","id":"' + ID + '"}'), 'PROTOCOL_VERSION');
addInvalid('major version 0', hdrFrame('{"v":0,"t":"d","ch":"x","id":"' + ID + '"}'), 'PROTOCOL_VERSION');
addInvalid('future major version with different fields reports the version, not malformed', hdrFrame('{"v":2,"kind":"new","t":7}'), 'PROTOCOL_VERSION');
addInvalid('unknown frame type', hdrFrame('{"v":1,"t":"x","ch":"x","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('frame type is case sensitive', hdrFrame('{"v":1,"t":"D","ch":"x","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('data frame without ch', hdrFrame('{"v":1,"t":"d","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('data frame without id', hdrFrame('{"v":1,"t":"d","ch":"x"}'), 'MALFORMED_FRAME');
addInvalid('message id of 15 characters', hdrFrame('{"v":1,"t":"d","ch":"x","id":"' + ID.slice(1) + '"}'), 'MALFORMED_FRAME');
addInvalid('message id of 17 characters', hdrFrame('{"v":1,"t":"d","ch":"x","id":"' + ID + 'A"}'), 'MALFORMED_FRAME');
addInvalid('identifier with a character outside the alphabet', hdrFrame('{"v":1,"t":"d","ch":"a+b","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('empty identifier', hdrFrame('{"v":1,"t":"d","ch":"","id":"' + ID + '"}'), 'MALFORMED_FRAME');
addInvalid('identifier of 65 characters', hdrFrame('{"v":1,"t":"d","dst":"' + 'a'.repeat(65) + '","ch":"x","id":"' + ID + '"}'), 'MALFORMED_FRAME');
// Phase 1B review finding 3: only a well-formed header may report PROTOCOL_VERSION. Escapes, duplicate unknown keys and v outside
// the JavaScript safe-integer range are malformed, never a version signal.
addInvalid('escaped key name is not read as v', hdrFrame('{"\\u0076":2}'), 'MALFORMED_FRAME');
addInvalid('future version with an escaped unknown value is malformed', hdrFrame('{"v":2,"x":"\\u00e9"}'), 'MALFORMED_FRAME');
addInvalid('future version with an escaped t is malformed', hdrFrame('{"v":2,"t":"\\u0064"}'), 'MALFORMED_FRAME');
addInvalid('duplicate unknown key before a future version is malformed', hdrFrame('{"x":1,"x":2,"v":2}'), 'MALFORMED_FRAME');
addInvalid('v above 2^53-1 is malformed', hdrFrame('{"v":9007199254740993}'), 'MALFORMED_FRAME');
addInvalid('v below -(2^53-1) is malformed', hdrFrame('{"v":-9007199254740993}'), 'MALFORMED_FRAME');
addInvalid('v at 2^53-1 is a version', hdrFrame('{"v":9007199254740991}'), 'PROTOCOL_VERSION');

// Size limits at the default of 65536 bytes
const maxBody = maxBodyFor(atLimitHeader, 65536);
const atLimit = frame(ascii(canon(atLimitHeader)), bigBody(maxBody));
const overLimit = frame(ascii(canon(atLimitHeader)), bigBody(maxBody + 1));
addInvalid('frame one byte over the default 64 KiB limit', overLimit, 'FRAME_TOO_LARGE');

const out = {
  $comment: 'Generated by generate-vectors.mjs. Do not edit by hand. Consumed by the .NET and TypeScript protocol tests.',
  defaultMaxFrameBytes: 65536,
  valid,
  invalid,
  limit: {name: 'frame exactly at the default 64 KiB limit decodes', header: atLimitHeader, bodyLength: maxBody, frameLength: atLimit.length, frameSha256Hex: (await import('node:crypto')).createHash('sha256').update(atLimit).digest('hex')},
  inner: {
    $comment: 'receiver is the role of the device that receives the message. json is UTF-8 text unless jsonHex is present. dotnetOnly cases are not run by the TypeScript tests (reason given).',
    valid: [],
    invalid: [],
  },
};

const iv = (name, receiver, json) => out.inner.valid.push({name, receiver, json});
const ii = (name, receiver, json, error, extra = {}) => out.inner.invalid.push({name, receiver, json, error, ...extra});
const MAXSAFE = 9007199254740991;

iv('hello both ways', 'pc', `{"seq":1,"ts":1764748800123,"kind":"hello","body":{"minor":0,"features":["resume","credit"]}}`);
iv('hello received by the mobile', 'mobile', `{"seq":1,"ts":1764748800123,"kind":"hello.ack","body":{"minor":0}}`);
iv('ack', 'pc', `{"seq":2,"ts":1,"kind":"ack","body":{"upTo":1}}`);
iv('agent.prompt to the PC with unicode text and a corr id', 'pc', `{"seq":3,"ts":1764748800123,"kind":"agent.prompt","corr":"c-7f3a","body":{"sessionId":"s1","text":"héllo € 😀 \\u00e9"}}`);
iv('agent.stream to the mobile', 'mobile', `{"seq":4,"ts":1764748800123,"kind":"agent.stream","body":{"sessionId":"s1","stream":"stdout","chunk":"hi","eof":false}}`);
iv('permission.decision to the PC', 'pc', `{"seq":5,"ts":1,"kind":"permission.decision","body":{"requestId":"r1","decision":"deny","scope":"once"}}`);
iv('error with optional corr', 'mobile', `{"seq":6,"ts":1,"kind":"error","body":{"code":"RATE_LIMITED","corr":"c-1","retryable":true}}`);
iv('unknown envelope and body fields are ignored', 'pc', `{"seq":7,"ts":1,"kind":"ping","extra":"x","body":{"future":{"a":[1,2,3]}}}`);
iv('kind without a specified body accepts any object (agent.list.result)', 'mobile', `{"seq":8,"ts":1,"kind":"agent.list.result","body":{"agents":[{"id":"a"}]}}`);
iv('seq at the largest safe integer', 'pc', `{"seq":${MAXSAFE},"ts":${MAXSAFE},"kind":"ping","body":{}}`);
iv('agent.start with options object', 'pc', `{"seq":9,"ts":1,"kind":"agent.start","body":{"agent":"claude","projectId":"p1","options":{"x":true}}}`);
iv('whitespace and key order are free in inner JSON', 'pc', `  {\n "body": {"upTo": 5},\n "kind": "ack", "ts": 2, "seq": 10 }  `);

ii('kind not on the allowlist', 'pc', `{"seq":1,"ts":1,"kind":"shell.exec","body":{"cmd":"dir"}}`, 'UNSUPPORTED_KIND');
ii('kind is case sensitive', 'pc', `{"seq":1,"ts":1,"kind":"Ping","body":{}}`, 'UNSUPPORTED_KIND');
ii('PC-to-mobile kind received by the PC (agent.stream)', 'pc', `{"seq":1,"ts":1,"kind":"agent.stream","body":{"sessionId":"s","stream":"o","chunk":"x","eof":true}}`, 'UNSUPPORTED_KIND');
ii('mobile-to-PC kind received by the mobile (agent.prompt)', 'mobile', `{"seq":1,"ts":1,"kind":"agent.prompt","body":{"sessionId":"s","text":"x"}}`, 'UNSUPPORTED_KIND');
ii('mobile-to-PC kind received by the mobile (permission.decision)', 'mobile', `{"seq":1,"ts":1,"kind":"permission.decision","body":{"requestId":"r","decision":"allow","scope":"once"}}`, 'UNSUPPORTED_KIND');
ii('seq missing', 'pc', `{"ts":1,"kind":"ping","body":{}}`, 'INVALID_MESSAGE');
ii('seq negative', 'pc', `{"seq":-1,"ts":1,"kind":"ping","body":{}}`, 'INVALID_MESSAGE');
ii('seq above 2^53-1', 'pc', `{"seq":9007199254740992,"ts":1,"kind":"ping","body":{}}`, 'INVALID_MESSAGE');
ii('seq fractional', 'pc', `{"seq":1.5,"ts":1,"kind":"ping","body":{}}`, 'INVALID_MESSAGE');
ii('seq is a string', 'pc', `{"seq":"1","ts":1,"kind":"ping","body":{}}`, 'INVALID_MESSAGE');
ii('ts is a string', 'pc', `{"seq":1,"ts":"1","kind":"ping","body":{}}`, 'INVALID_MESSAGE');
ii('kind missing', 'pc', `{"seq":1,"ts":1,"body":{}}`, 'INVALID_MESSAGE');
ii('kind is not a string', 'pc', `{"seq":1,"ts":1,"kind":7,"body":{}}`, 'INVALID_MESSAGE');
ii('empty kind', 'pc', `{"seq":1,"ts":1,"kind":"","body":{}}`, 'INVALID_MESSAGE');
ii('corr contains a space', 'pc', `{"seq":1,"ts":1,"kind":"ping","corr":"a b","body":{}}`, 'INVALID_MESSAGE');
ii('corr longer than 64', 'pc', `{"seq":1,"ts":1,"kind":"ping","corr":"${'a'.repeat(65)}","body":{}}`, 'INVALID_MESSAGE');
ii('corr is null', 'pc', `{"seq":1,"ts":1,"kind":"ping","corr":null,"body":{}}`, 'INVALID_MESSAGE');
ii('body missing', 'pc', `{"seq":1,"ts":1,"kind":"ping"}`, 'INVALID_MESSAGE');
ii('body is an array', 'pc', `{"seq":1,"ts":1,"kind":"ping","body":[]}`, 'INVALID_MESSAGE');
ii('body is null', 'pc', `{"seq":1,"ts":1,"kind":"ping","body":null}`, 'INVALID_MESSAGE');
ii('message is an array', 'pc', `[1,2]`, 'INVALID_MESSAGE');
ii('ack without upTo', 'pc', `{"seq":1,"ts":1,"kind":"ack","body":{}}`, 'INVALID_MESSAGE');
ii('ack upTo is a string', 'pc', `{"seq":1,"ts":1,"kind":"ack","body":{"upTo":"3"}}`, 'INVALID_MESSAGE');
ii('ack upTo is negative', 'pc', `{"seq":1,"ts":1,"kind":"ack","body":{"upTo":-3}}`, 'INVALID_MESSAGE');
ii('permission.decision with an unknown decision', 'pc', `{"seq":1,"ts":1,"kind":"permission.decision","body":{"requestId":"r","decision":"maybe","scope":"once"}}`, 'INVALID_MESSAGE');
ii('permission.decision without scope', 'pc', `{"seq":1,"ts":1,"kind":"permission.decision","body":{"requestId":"r","decision":"allow"}}`, 'INVALID_MESSAGE');
ii('agent.lifecycle with an unknown state', 'mobile', `{"seq":1,"ts":1,"kind":"agent.lifecycle","body":{"sessionId":"s","state":"sleeping"}}`, 'INVALID_MESSAGE');
ii('agent.stream eof is not a boolean', 'mobile', `{"seq":1,"ts":1,"kind":"agent.stream","body":{"sessionId":"s","stream":"o","chunk":"x","eof":"no"}}`, 'INVALID_MESSAGE');
ii('optional field with null (hello.features)', 'pc', `{"seq":1,"ts":1,"kind":"hello","body":{"minor":0,"features":null}}`, 'INVALID_MESSAGE');
ii('features array with a non-string item', 'pc', `{"seq":1,"ts":1,"kind":"hello","body":{"minor":0,"features":["a",1]}}`, 'INVALID_MESSAGE');
ii('features array over 64 items', 'pc', `{"seq":1,"ts":1,"kind":"hello","body":{"minor":0,"features":[${Array.from({length: 65}, () => '"f"').join(',')}]}}`, 'INVALID_MESSAGE');
ii('agent.start options is an array', 'pc', `{"seq":1,"ts":1,"kind":"agent.start","body":{"agent":"a","projectId":"p","options":[]}}`, 'INVALID_MESSAGE');
ii('string field over its cap (sessionId 129 bytes)', 'pc', `{"seq":1,"ts":1,"kind":"agent.stop","body":{"sessionId":"${'s'.repeat(129)}"}}`, 'INVALID_MESSAGE');
ii('string cap counts UTF-8 bytes, not characters (65 two-byte characters in a 128-byte field)', 'pc', `{"seq":1,"ts":1,"kind":"agent.stop","body":{"sessionId":"${'é'.repeat(65)}"}}`, 'INVALID_MESSAGE');
ii('agent.prompt text over 32768 bytes', 'pc', `{"seq":1,"ts":1,"kind":"agent.prompt","body":{"sessionId":"s","text":"${'a'.repeat(32769)}"}}`, 'INVALID_MESSAGE');
ii('unknown body field over the generic string cap (32769 bytes)', 'pc', `{"seq":1,"ts":1,"kind":"ping","body":{"x":"${'a'.repeat(32769)}"}}`, 'INVALID_MESSAGE');
ii('nested array over 256 items in an open object', 'pc', `{"seq":1,"ts":1,"kind":"ping","body":{"x":[${Array.from({length: 257}, () => '0').join(',')}]}}`, 'INVALID_MESSAGE');
ii('property name over 256 bytes', 'pc', `{"seq":1,"ts":1,"kind":"ping","body":{"${'k'.repeat(257)}":1}}`, 'INVALID_MESSAGE');
ii('not JSON', 'pc', `not json`, 'MALFORMED_FRAME');
ii('empty input', 'pc', ``, 'MALFORMED_FRAME');
ii('trailing comma', 'pc', `{"seq":1,"ts":1,"kind":"ping","body":{},}`, 'MALFORMED_FRAME');
ii('comment inside JSON', 'pc', `{"seq":1,"ts":1,/*x*/"kind":"ping","body":{}}`, 'MALFORMED_FRAME');
ii('trailing garbage after the object', 'pc', `{"seq":1,"ts":1,"kind":"ping","body":{}} x`, 'MALFORMED_FRAME');
ii('nesting deeper than 16 levels', 'pc', `{"seq":1,"ts":1,"kind":"ping","body":{"a":${'['.repeat(16)}${']'.repeat(16)}}}`, 'MALFORMED_FRAME');
ii('invalid UTF-8 (lone 0xFF byte inside a string)', 'pc', ``, 'MALFORMED_FRAME', {jsonHex: hex(Buffer.concat([ascii('{"seq":1,"ts":1,"kind":"ping","body":{"x":"'), Buffer.from([0xff]), ascii('"}}')]))});
ii('overlong UTF-8 encoding inside a string', 'pc', ``, 'MALFORMED_FRAME', {jsonHex: hex(Buffer.concat([ascii('{"seq":1,"ts":1,"kind":"ping","body":{"x":"'), Buffer.from([0xc0, 0xaf]), ascii('"}}')]))});
ii('UTF-8 byte order mark before the JSON', 'pc', ``, 'MALFORMED_FRAME', {jsonHex: hex(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), ascii('{"seq":1,"ts":1,"kind":"ping","body":{}}')]))});
ii('unpaired surrogate escape in a string', 'pc', `{"seq":1,"ts":1,"kind":"ping","body":{"x":"\\ud800"}}`, 'MALFORMED_FRAME');
ii('duplicate key in the envelope', 'pc', `{"seq":1,"seq":2,"ts":1,"kind":"ping","body":{}}`, 'MALFORMED_FRAME', {dotnetOnly: 'JSON.parse cannot report duplicate keys; the peer is already authenticated, so the TypeScript side keeps the last value'});
ii('duplicate key in the body', 'pc', `{"seq":1,"ts":1,"kind":"ack","body":{"upTo":1,"upTo":2}}`, 'MALFORMED_FRAME', {dotnetOnly: 'JSON.parse cannot report duplicate keys; the peer is already authenticated, so the TypeScript side keeps the last value'});
ii('integer written as 1.0 or 1e2 is not accepted as an integer', 'pc', `{"seq":1.0,"ts":1,"kind":"ping","body":{}}`, 'INVALID_MESSAGE', {dotnetOnly: 'JSON.parse turns 1.0 into the integer 1; only the .NET side can see the literal'});
// Phase 1B review findings 1, 2 and 7: text-level errors anywhere in the document, not only in body string values, and before
// the kind and direction checks.
ii('unpaired surrogate escape in a body property name', 'pc', `{"seq":1,"ts":2,"kind":"ping","body":{"\\ud800":1}}`, 'MALFORMED_FRAME');
ii('unpaired low surrogate escape in an envelope property name', 'pc', `{"seq":1,"ts":2,"kind":"ping","\\udc00":1,"body":{}}`, 'MALFORMED_FRAME');
ii('unpaired surrogate escape in a property name of an unknown envelope object', 'pc', `{"seq":1,"ts":2,"kind":"ping","x":{"\\udc00":1},"body":{}}`, 'MALFORMED_FRAME');
ii('unpaired surrogate escape in an unknown envelope string', 'pc', `{"seq":1,"ts":2,"kind":"ping","x":"\\ud800","body":{}}`, 'MALFORMED_FRAME');
ii('reversed surrogate pair escape', 'pc', `{"seq":1,"ts":2,"kind":"ping","body":{"x":"\\udc00\\ud800"}}`, 'MALFORMED_FRAME');
ii('invalid string is reported before the direction check', 'mobile', `{"seq":1,"ts":1,"kind":"agent.stop","body":{"sessionId":"\\ud800"}}`, 'MALFORMED_FRAME');
for (const [label, bytes] of [['lone 0xFF', [0xff]], ['overlong C0 80', [0xc0, 0x80]], ['UTF-8 encoded surrogate ED A0 80', [0xed, 0xa0, 0x80]], ['code point above U+10FFFF', [0xf4, 0x90, 0x80, 0x80]], ['lone continuation byte 0x80', [0x80]]]) {
  ii(`invalid UTF-8 (${label}) in an unknown envelope string`, 'pc', ``, 'MALFORMED_FRAME', {jsonHex: hex(Buffer.concat([ascii('{"seq":1,"ts":2,"kind":"ping","x":"'), Buffer.from(bytes), ascii('","body":{}}')]))});
}
// Decision of 2026-12-04: 32 KiB string caps, 1024 properties per object, 65,519-byte encoded inner message.
const keys = (n, prefix = 'k') => Array.from({length: n}, (_, i) => `"${prefix}${i}":0`).join(',');
iv('agent.prompt text at exactly 32768 bytes', 'pc', `{"seq":1,"ts":1,"kind":"agent.prompt","body":{"sessionId":"s","text":"${'a'.repeat(32768)}"}}`);
iv('agent.stream chunk at exactly 32768 bytes', 'mobile', `{"seq":1,"ts":1,"kind":"agent.stream","body":{"sessionId":"s","stream":"stdout","chunk":"${'a'.repeat(32768)}","eof":false}}`);
iv('object with exactly 1024 properties', 'pc', `{"seq":1,"ts":1,"kind":"ping","body":{${keys(1024)}}}`);
ii('body object with 1025 properties', 'pc', `{"seq":1,"ts":1,"kind":"ping","body":{${keys(1025)}}}`, 'MALFORMED_FRAME');
ii('nested object with 1025 properties inside an open field', 'pc', `{"seq":1,"ts":1,"kind":"agent.start","body":{"agent":"a","projectId":"p","options":{"x":{${keys(1025)}}}}}`, 'MALFORMED_FRAME');
ii('envelope with 1025 properties', 'pc', `{"seq":1,"ts":1,"kind":"ping","body":{},${keys(1021, 'x')}}`, 'MALFORMED_FRAME');
ii('encoded inner message over 65519 bytes (escapes expand a string within its cap)', 'pc', `{"seq":1,"ts":1,"kind":"agent.prompt","body":{"sessionId":"s","text":"${'\\u0001'.repeat(11000)}"}}`, 'FRAME_TOO_LARGE');
iv('valid surrogate pair escape in a property name', 'pc', `{"seq":1,"ts":2,"kind":"ping","body":{"\\ud83d\\ude00":1}}`);

// Associated data for transport messages: the canonical header without src (protocol doc section 3, Phase 1B).
out.associatedData = [
  {name: 'data frame through the Relay', header: {v: 1, t: 'd', dst: 'PCDEVICE0000000000000000AB', src: 'MOBILE00000000000000000000', ch: 'agent', id: ID}},
  {name: 'direct data frame without dst and src', header: {v: 1, t: 'd', ch: 'agent', id: ID}},
  {name: 'handshake frame', header: {v: 1, t: 'hs', dst: 'PCDEVICE0000000000000000AB', ch: 'ctl', id: ID}},
].map((e) => {
  const {src, ...rest} = e.header;
  return {...e, adHex: hex(ascii(canon(rest)))};
});

writeFileSync(join(here, 'frame-vectors-v1.json'), JSON.stringify(out, null, 1));
console.log(`wrote frame-vectors-v1.json: ${valid.length} valid frames, ${invalid.length} invalid frames, ${out.inner.valid.length} valid + ${out.inner.invalid.length} invalid inner messages; at-limit frame = ${atLimit.length} bytes`);

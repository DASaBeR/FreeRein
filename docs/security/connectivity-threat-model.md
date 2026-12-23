# Connectivity Threat Model

**Status:** Proposed · **Last updated:** 2026-12-23 (agent hooks, TB7 and §12) · **Method:** assets → trust boundaries → adversaries → STRIDE → mitigations → tests → residual risk

**Existing:** none (empty repository). This models the proposed design in [connectivity-overview.md](../architecture/connectivity-overview.md). No mitigation listed here is implemented or verified yet.

## 1. Assets

| ID | Asset | Location |
|----|-------|----------|
| A1 | Device private keys (X25519 Noise static key, Ed25519 relay signing key) | Each device's secure store |
| A2 | Noise session keys | Device memory only |
| A3 | Pairing one-time secret (PSK) | QR code and PC memory, for ≤ 120 s |
| A4 | Application content: prompts, agent output, terminal output, file paths, permission requests | Endpoints only |
| A5 | Ability to cause actions on the PC (start agents, approve permissions) | PC Companion |
| A6 | Pair grants and device registrations | Relay SQLite and device pair stores |
| A7 | Relay availability | Relay host |
| A8 | Metadata: who talks to whom, when, how much | Relay, network |
| A9 | Hook secret (lets a local caller post agent questions and approvals, and read the answers) | `<DataDir>/hooks/claude-hook-secret`; a copy in `~/.claude/settings.json` |
| A10 | The user's agent settings files that FreeRein edits | `~/.claude/settings.json`, `~/.codex/hooks.json` |

## 2. Trust boundaries

```mermaid
flowchart LR
    M[Mobile app] -- TB1: network --> R[Relay]
    R -- TB1: network --> P[PC Companion]
    M -- TB2: LAN / private net --> P
    P -- TB3: process boundary --> AG[Agent processes]
    AG -- TB4: internet --> AI[AI providers]
    OP[Relay operator] -. TB5: admin .-> R
    AG -- TB7: agent hooks over loopback --> P
```

- **Trusted:** the PC Companion process (the execution boundary) and the Mobile app process for the user's own session.
- **Untrusted:** the network, the Relay (assumed possibly compromised, malicious, misconfigured, or run by a third party), other tenants, and discovery responses.
- **Exception for the browser client (D10-2):** the Relay serves the browser app's code. For a browser pair, the Relay operator is therefore **trusted to deliver unmodified code**, and the blind-Relay property above does not hold for that pair. Native-app pairs keep the fully blind Relay property. See §11.
- **Out of scope:** agent processes and AI providers. FreeRein relays their output but does not sandbox them.
- **TB7, agent hooks:** Claude Code and Codex call the Companion on loopback before a question or a tool approval, and FreeRein can answer for the user. The agent is not trusted to tell the truth about what it will do, and other local callers are not trusted at all. See §4.4.

## 3. Adversaries

| ID | Adversary | Capabilities |
|----|-----------|--------------|
| T1 | Passive network observer | Sees packets on the LAN, ISP, or Wi-Fi |
| T2 | Active LAN attacker | Spoofs mDNS, MITMs TCP, runs a fake PC |
| T3 | Malicious or compromised Relay | Reads, drops, reorders, replays, and injects frames. Sees all metadata. Lies about routing. |
| T4 | Other Relay tenant | A legitimately registered device that tries to reach devices outside its pairs |
| T5 | Unregistered internet client | Connects to the Relay or a port-forwarded PC listener |
| T6 | Thief of an unlocked or locked phone | Physical access to a paired Mobile |
| T7 | Shoulder-surfer / QR photographer | Sees or captures the pairing QR |
| T8 | Local malware on the PC as the same user | Reads user files and process memory |
| T10 | Web page or other local program (not running as malware) | A site in the user's browser sends requests to `127.0.0.1`, including through DNS rebinding. A local tool calls the hook endpoints. |
| T9 | Script injected into the browser app | XSS, a malicious or compromised Relay operator serving altered code, or a malicious browser extension. Runs with the page's rights: reads decrypted keys and session content, sends commands. |

## 4. STRIDE by boundary

### TB1/TB2: Network and Relay

| Threat | Example | Mitigation | Test |
|--------|---------|------------|------|
| **S**poofing a PC | T2 runs a fake PC that the Mobile discovers | Discovery never authorizes. KK requires the pinned PC static key. First pairing pins the key from the QR. | `Sec_FakePcRejected` |
| Spoofing a Mobile | T5 connects to the PC listener | KK fails unless the initiator's static key is in the pair store. XXpsk3 is accepted only inside an open pairing window, with a valid PSK. | `Sec_UnpairedInitiatorRejected` |
| Relay impersonation | T3 / DNS hijack presents a fake relay | E2E trust never depends on the Relay. A fake Relay can only deny service. Optional TLS certificate pinning for the Relay. | `Sec_RelayCannotImpersonatePeer` |
| **T**ampering | T3 modifies a ciphertext | AEAD (ChaCha20-Poly1305). A failed tag closes the session. | `Sec_ModifiedFrameClosesSession` |
| Replay | T3 replays an old frame or handshake | Implicit Noise nonces: a replayed transport frame fails decryption. Fresh ephemeral keys in every handshake. App-level `seq` plus a dedupe window across resumes. | `Sec_ReplayedFrameRejected`, `Sec_ReplayedHandshakeFails` |
| Injection | T3/T4 injects a frame into a pair | No key → no valid AEAD tag. The Relay sets the source ID from the authenticated connection. | `Sec_InjectedFrameRejected` |
| Downgrade | T2/T3 strips the version or forces a weaker pattern | Version, pattern, and mode are bound into the Noise prologue. The minimum version is enforced. No plaintext mode exists. | `Sec_DowngradeFails` |
| **R**epudiation | "I didn't approve that permission" | The PC audit log records each remote action with the device ID and time. | `Audit_RecordsRemoteActions` |
| **I**nformation disclosure | T1/T3 read content | Noise E2E. WSS for metadata on the wire. No content in Relay logs. | `Sec_RelaySeesOnlyCiphertext` |
| Key leakage through logs | Developer logs a key or token | Logging redaction; `SecretBytes` types without `ToString`; a CI test that scans logs for key material. | `Sec_NoSecretsInLogs` |
| **D**oS | T5 floods handshakes; T4 floods frames | Per-IP handshake rate limits; per-device frame and byte rate limits; connection quotas; frame size cap; bounded queues; auth timeout. | `Relay_RateLimits`, `Relay_OversizedFrameClosed` |
| **E**levation (cross-tenant) | T4 sets `dst` to another tenant's device | Server-side check: `dst` must have a grant with the authenticated source. Otherwise the frame is dropped and an error counted. | `Sec_CrossTenantRoutingDenied`, `Sec_DestinationIdManipulation` |
| Unauthorized registration | T5 registers devices | One-time, expiring enrollment invites. Hashed at rest. | `Relay_InviteSingleUse`, `Relay_InviteExpiry` |
| Unauthorized pairing | T4 claims a pair with a victim's PC | A grant requires signatures from both devices plus a successful pairing handshake. Rendezvous IDs are single use. | `Sec_UnilateralPairGrantRejected` |
| Open-proxy abuse | Use the Relay to reach arbitrary hosts | The Relay has no forwarding or CONNECT feature. It only delivers frames to connected registered devices. | Design review, plus `Relay_NoArbitraryForwarding` |

### TB3: PC Companion → Agents

| Threat | Mitigation | Test |
|--------|------------|------|
| A remote message is interpreted as an OS command | Typed allowlist of message kinds. No shell-exec message. Agent Adapters build process arguments from validated fields (no string concatenation into a shell). | `Sec_UnknownKindRejected`, `Sec_NoShellInjection` |
| Silent permission approval | Agent permission prompts are always forwarded to the user. No auto-approve unless the user explicitly configures it in the agent itself. | `Perm_NeverAutoApproved` |
| A compromised Mobile does damage | Pair policy (projects, capabilities). Revocation from the PC. Audit log. | `Policy_EnforcedPerPair` |

### TB6: Browser client (remote access plan, Phase 11)

The browser app is the same React Native screens built with react-native-web. The Relay serves it from the same origin as `/ws`. Its pairs use the same Noise protocol and report platform `web`; by D11-2 they get the same policy defaults as phones.

| Threat | Mitigation | Test |
|--------|------------|------|
| Relay operator serves altered app code (T3/T9) | **Not mitigated: accepted by D10-2.** The operator is trusted to deliver code for browser pairs. In the intended setup the user runs their own Relay. Users who do not trust the Relay operator use the native app. | Documented here |
| Injected script steals keys (T9) | **Partly mitigated: accepted risk D11-1.** Keys are stored in IndexedDB encrypted with a non-extractable AES-GCM key, so storage dumps and copies of the database are useless without the browser. Script in the page can still decrypt them like the app does. Defences: strict CSP (`default-src 'none'`, `script-src 'self'`, no inline script, no third-party origins), no third-party code at runtime, `frame-ancestors 'none'`. Recovery: revoke the browser from the PC dashboard. | `RelayWebAppTests` (CSP and headers), `web-client.test.ts` (encrypted store) |
| Session or keys sent to another server | CSP `connect-src` allows only `'self'` and `wss://<this host>`. The app refuses a pairing code whose server is not the page's own origin. | `RelayWebAppTests`, `web-client.test.ts` |
| Pairing secret leaks through the link | The web link is `https://<relay>/pair#<payload>`. The fragment is never sent to the server, and the app removes it from the address bar and history after reading it. `Referrer-Policy: no-referrer`. The PSK is still single use and expires in ≤ 120 s. | `PairingWebLinkTests` |
| Clickjacking or framing the app | `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`. | `RelayWebAppTests` |
| Fake Relay with a self-signed certificate | Browsers cannot pin a certificate, so the browser app is offered only for a Relay with a publicly trusted certificate (domain mode). The Companion emits the web link only when the Relay has no SPKI pin. | `PairingWebLinkTests` |
| Stale or mixed app versions | `index.html` is served `no-cache`; build files under `/assets` are content-hashed and immutable. | `RelayWebAppTests` |
| Direct LAN connection from a page | Not offered: an `https` page cannot open `ws://` to the PC. Browser pairs always go through the Relay, so all of §6 applies. | Design |

### TB7: Agent hooks (Phase 11C)

FreeRein installs hooks so that, while the user is away, Claude Code's questions and tool approvals and Codex's approvals are answered from paired devices or the dashboard, and a device can stop a Claude Code session in VS Code.
- **Claude Code** sends `http` hooks to `127.0.0.1:<dashboard port>/hooks/claude/*`: `PreToolUse` for every tool, and `PermissionRequest`.
- **Codex** has no `http` hooks, so its `PermissionRequest` hook runs a PowerShell forwarder from the data folder. The forwarder posts to `/hooks/codex/permission-request`.

| Threat | Mitigation | Test |
|--------|------------|------|
| Fake hook calls (T10, T5): a local tool or a web page posts a made-up question or approval to the user's phone, or reads an answer | Each call must carry the per-install hook secret, compared in constant time. The dashboard port listens on loopback only. The local guard runs before every endpoint: loopback peers only, a loopback `Host` (against DNS rebinding), and same-origin state changes. The wrong event, bad JSON or a body over 1 MiB is refused. | `Hook_endpoints_require_the_secret`, `Codex_endpoint_requires_the_secret_answers_no_decision_and_is_shown_separately`, `Hook_endpoints_refuse_wrong_event_bad_json_and_oversized_bodies`, `LocalApiGuardTests` |
| The hook secret leaks | Plain text in two files readable only by the user: the data folder and `~/.claude/settings.json`, where Claude Code needs it. It is not in `~/.codex/hooks.json`; the forwarder reads it from the data folder when it runs. It never appears in the dashboard API or the logs, which keep only metadata (event, tool, time). A same-user process can read it (T8, out of scope). That process could drive the agent directly anyway. | `Hook_endpoints_answer_no_decision_and_record_only_metadata`, `Install_writes_one_permission_hook_and_the_forwarder_without_the_secret_in_hooks_json` |
| A hook treated as a security gate | **A hook is not a gate.** If the Companion is stopped, slow, or refuses, the agent goes on as without FreeRein and asks in its own window. Nothing is ever allowed without an explicit decision. When nobody decides in time, the call is **denied** with a message, and an unanswered question tells Claude to ask again. "Decide in VS Code instead" and turning Away off hand the call back to the local window. The forwarder exits 0 with no output on any error, so Codex asks as usual. | `No_decision_in_time_denies_with_a_message_and_never_allows`, `Release_away_off_and_a_dropped_request_hand_the_approval_back_to_vs_code`, `Forwarder_prints_nothing_and_exits_0_when_the_companion_is_not_there_or_has_no_decision` |
| A device answers, approves or stops without the right (T4, T6) | Checked per right and per workspace, failing closed, at delivery and again at the answer:<br>• questions need `mayReadSessions` plus `maySendPrompts`;<br>• approvals need `mayApprovePermissions`;<br>• Away needs `maySendPrompts`;<br>• Stop needs `mayStopAgents`.<br>Cards go only to paired, unrevoked devices with that right. A session counts only if its folder is in an approved workspace. Revoking a device ends its answers. | `Device_decision_needs_the_approval_right_for_the_workspace`, `ClaudeAway_needs_the_prompt_right`, `Agent_stop_for_a_vs_code_session_lands_at_its_next_tool_call` |
| Silent or raced approval | Allow is never implied. The first explicit decision wins, and every other device and the dashboard close the card. The browser asks for its sensitive-action check before Allow; the dashboard asks for confirmation. | `Allow_returns_an_allow_decision_closes_every_card_and_is_audited` |
| "I never approved that" (repudiation) | Every approval outcome is audited as `claude.approval` or `codex.approval`, with the device (or `LOCAL_COMPANION`), the decision, the reason (`no decision in time`, `moved to VS Code`, `stopped by user`) and the tool name. The command, file or patch is never logged. Device answers to questions are audited by the router as `agent.prompt` metadata. | `Allow_returns_an_allow_decision_closes_every_card_and_is_audited`, `Codex_approvals_say_codex_on_the_card_the_dashboard_and_in_the_audit` |
| Text from a device steers the agent | Device text reaches Claude only as the answer to Claude's own question (`updatedInput.answers`), the same trust as sending a prompt. Deny and stop messages are fixed strings. FreeRein does **not** inject device text through a `Stop` hook: Claude Code marks hook text as relayed data, and the 11C-7 spike showed Claude rightly refuses to treat it as the user's words. That route was dropped rather than worked around. | 11C-7 spike (plan) |
| Damage to the user's agent settings (A10) | Only FreeRein's own entries are added or removed: recognised by the secret header (Claude Code) or the forwarder's file name (Codex). The file must be strict JSON; a file with comments is refused and left untouched. A timestamped backup is written first, and the file is replaced atomically. | `Install_keeps_other_settings_and_hooks_and_backs_up_first`, `Non_strict_or_non_object_files_are_refused_and_left_unchanged`, `Install_keeps_other_hooks_backs_up_first_and_uninstall_restores_the_structure` |
| The Codex forwarder is swapped or edited | It sits in the user's data folder (writable only by the user, T8 out of scope). The dashboard shows **Needs update** when its content differs. Codex runs a non-managed hook only after the user trusts it, and trust is tied to the entry, so a changed entry is skipped until trusted again. `-ExecutionPolicy Bypass` applies only to that one script run. | `Changed_port_or_edited_forwarder_shows_outdated_and_reinstall_fixes_it_without_duplicates` |
| Stop misused or stuck | Only a device with `mayStopAgents` for the workspace. It is refused when the hooks are not installed, so a device never believes a stop that cannot happen. An armed stop is used once, and lapses after 3 minutes, so a later turn started at the PC is not stopped. Stop only ends a turn: it denies one tool call. | `Armed_stop_denies_the_next_tool_call_once_and_ends_the_turn`, `Armed_stop_lapses_when_no_further_step_comes`, `Stop_is_refused_and_never_offered_without_the_hooks` |
| PC notifications show content | The Windows notification shows the first line of a question or command, and can be seen on the PC screen. It can be turned off in the dashboard (`pcNotifications`). The XML is escaped. | `Toast_text_is_escaped_and_opens_the_dashboard` |
| Content and metadata on the way to the phone | Questions, approvals and Stop states travel in the same Noise-encrypted frames as other content. §6 still applies: frame timing can show the Relay that the agent is waiting on the user. | TB1 tests |

## 5. Physical and pairing threats

| Threat | Mitigation |
|--------|-----------|
| T6 stolen phone | The app can require device biometric or PIN before sending commands (configurable). Revoke from the PC, plus Relay grant deletion. Keys are non-exportable on the Mobile. |
| T7 photographed QR | The QR expires in ≤ 120 s and is single use. A SAS confirmation on both screens is required. The PC shows the name and fingerprint of the device that paired. |
| T6 stolen device with a paired browser | Browser keys are **not** hardware-backed or non-exportable (D11-1). Anyone who can use the browser profile can use the pair. Sensitive actions ask for a WebAuthn platform check (Face ID, Touch ID, Windows Hello, device PIN) when available; without one they fall back to a plain confirmation dialog. Revoke the browser from the PC. |
| T8 same-user malware on the PC | **Not mitigated.** DPAPI CurrentUser keys can be decrypted by any process running as that user. Documented as a residual risk. |

## 6. Metadata visible to the Relay

E2E encryption does not hide the following from the Relay. This is stated plainly in the user documentation.

- Device routing IDs and which devices are paired.
- Device and Relay IP addresses.
- Connection times, durations, and reconnect patterns.
- Frame count, sizes, and timing. These can reveal activity such as "agent is streaming large output".
- Tenant labels set by the operator.

Padding to hide frame sizes is **not** in v1 (see open questions).

## 7. Residual risks and out-of-scope items

1. A compromised PC or same-user malware: full compromise of the PC side.
2. Malicious agent output (for example, prompt injection that persuades the user to approve something). FreeRein shows it faithfully and cannot judge intent.
3. Relay availability: a malicious Relay can always drop traffic.
4. Metadata analysis (see §6).
5. Port-forwarded listener: the pre-authentication parser is internet-exposed, so it is fuzzed and kept minimal.
6. Supply chain of the crypto and React Native native libraries (ADR-003): pinned versions, lockfiles, review on upgrade. For the browser app this also covers react-native-web, jsQR and the Vite build, which are bundled into the served code.
7. Browser pairs trust the Relay operator to deliver unmodified code (D10-2). A malicious operator can take over every browser pair on that Relay.
8. Browser keys can be copied by script running in the page (D11-1). They stay usable until the browser is revoked.
9. Agent hooks are not a security gate (TB7). If the Companion is down, the agent asks locally as usual. If the hooks are removed or the user does not trust the Codex hook, nothing goes to the phone.
10. A paired device with the prompt right answers Claude's questions with free text that Claude follows, just as it can send prompts. Limit the rights per device and revoke a lost device.
11. A Stop from a device lands only at the agent's next tool call. Text Claude is already writing finishes first.

## 8. Assumptions

- The Noise patterns provide the documented properties when implemented to spec, verified with test vectors.
- OS secure storage behaves as documented by the platform vendor.
- The user scans the QR code from the real PC screen. The QR channel is an authentic out-of-band channel.
- Browser client: the web PKI authenticates the Relay's domain, and the browser enforces the CSP and the same-origin policy.

## 9. Open questions

1. ~~Should frame-size padding (buckets) be offered as an opt-in privacy setting?~~ **Decided 2026-12-06: skip in v1** (defer as a later opt-in due to 3–6 KiB/s mobile paths).
2. ~~Should Relay TLS certificate pinning be on by default for self-signed deployments?~~ **Decided 2026-12-06: mandatory SPKI pinning for self-signed Relay certs** (no unpinned bypass); optional for CA-signed certs.
3. ~~Should the Mobile require a biometric before each permission approval, or only per session?~~ **Decided 2026-12-06: configurable — per-session unlock by default, with an opt-in setting to require biometric/PIN before each permission approval.**

## 10. Security limitations summary

This design protects content confidentiality and integrity, and command authorization, against the network and the Relay. It does **not** protect against: a compromised endpoint, metadata analysis, denial of service by the Relay operator, or same-user malware on the PC.

## 11. Browser client summary

For browser pairs the guarantee is weaker than for native pairs. The network still cannot read or change content, but the Relay operator is trusted to serve honest code (D10-2), and script running in the page can copy the browser's keys (D11-1). The native app keeps the blind-Relay property and hardware-backed keys. Use it when you do not run the Relay yourself.

## 12. Agent hooks summary

The hooks let paired devices and the dashboard answer the agent while the user is away. They never decide on their own. A missing or failing Companion means the agent asks locally. No answer in time means the call is denied. The endpoints accept only loopback calls that carry the hook secret, and each device right is checked per workspace. Every approval outcome is audited as metadata. The protection ends at the user's account on the PC: same-user processes can read the secret and the settings files (T8).

// FreeRein connectivity protocol v1: TypeScript implementation. Codec (Phase 1A) and Noise secure channel primitives (Phase 1B). No I/O.
export * from './constants';
export * from './errors';
export {
  associatedData,
  canonicalHeaderText,
  encodeHeader,
  isIdentifierChar,
  isValidIdentifier,
  isValidMessageId,
  parseHeader,
  requiresChannelAndId,
  validateHeader,
  type FrameType,
  type OuterHeader,
} from './header';
export {decodeFrame, encodeFrame, type Frame} from './frame';
export {decodeInner, encodeInner, utf8Length, type InnerMessage, type JsonObject, type PeerRole} from './inner';
export {defaultSchema, parseSchema, type FieldSpec, type FieldType, type KindDirection, type KindSpec, type MessageSchema, type SchemaLimits} from './schema';
export {isSupportedMajor, negotiateMinor} from './version';
export {nobleCrypto, type NoiseCrypto} from './noise/crypto';
export {
  DEFAULT_REKEY_POLICY,
  MAX_MESSAGE_LENGTH,
  MAX_PLAINTEXT_LENGTH,
  NoiseError,
  NoiseHandshake,
  NoiseHandshakeResult,
  NoiseKeyPair,
  NoiseTransportSession,
  protocolName,
  type NoiseFailure,
  type NoiseHandshakeOptions,
  type NoisePattern,
  type RekeyPolicy,
} from './noise/noise';
export {base32, computeSas, deviceIds, prologue, sign, signingPublicKey, verify, SAS_DIGITS, type NoiseMode} from './noise/freerein';
export {
  DiagnosticCode,
  diagnoseConnectionFailure,
  diagnosticMessage,
  fromProtocolError,
  linkQualityMessage,
  meshVpnUnavailableHint,
  portForwardingWarning,
  type ConnectFailureContext,
  type DiagnosticHint,
  type DiagnosticReport,
  type EndpointKind,
  type LinkQualityLevel,
} from './diagnostics';
export {
  ConnectionStateTracker,
  DEFAULT_BACKOFF_CONFIG,
  DEFAULT_TIMING_CONFIG,
  PeerEndpointBook,
  classifyTailscaleAdapter,
  computeBackoffMs,
  parseManualEndpoint,
  planEndpointRace,
  selectEndpoints,
  type AdaptiveTimingConfig,
  type AdapterState,
  type BackoffConfig,
  type ConnectionEndpoint,
  type ConnectionState,
  type EndpointSelectionOptions,
  type LinkQuality,
  type NetworkAvailability,
  type NetworkTransportKind,
  type NonVpnNetworkMonitor,
  type StaggeredEndpointAttempt,
} from './connection';
export {
  decodeBase64Url,
  encodeBase64Url,
  encodePairStatementCanonical,
  encodePairingMessage3Payload,
  isValidSpkiPin,
  normalizePairingLink,
  parsePairingUri,
  webPairingLinkHost,
  signPairStatement,
  verifyPairStatement,
  type PairStatement,
  type PairingMessage3Payload,
  type PairingQrPayload,
} from './pairing';
export {
  MobileNetworkController,
  type MobileNetworkControllerOptions,
  type NetworkAction,
} from './network-controller';
export {
  DEFAULT_ACK_EVERY_MESSAGES,
  DEFAULT_ACK_MAX_DELAY_MS,
  DEFAULT_CREDIT_REPLENISH_THRESHOLD_BYTES,
  DEFAULT_STREAM_WINDOW_BYTES,
  ResumeCursorTracker,
  StreamCreditGrantor,
  type AckPayload,
  type CreditPayload,
  type ResumeRequestPayload,
} from './reliability';
export {
  BiometricGuard,
  buildConnectionScreenView,
  verifyRelayTlsPin,
  type BiometricPolicyMode,
  type ConnectionScreenView,
  type RelayTlsPinConfig,
  type RelayTlsPinResult,
} from './ui-models';
export {
  RelayAuthClient,
  buildRelayAuthSigningInput,
  buildRelayRevokeSigningInput,
  createRuntimeWebSocketFactory,
  generateMobileIdentity,
  restoreMobileIdentity,
  wrapDirectSocket,
  type BinarySocket,
  type BinarySocketFactory,
  type FrameTransport,
  type MobileDeviceIdentity,
  type RelayClientStatus,
  type RelayPresenceUpdate,
} from './relay-client';
export {
  RelayPairingError,
  connectRelayWithOptionalEnroll,
  describeRelayFailure,
  pairThroughRelay,
  registerWithRelayAfterLocalPairing,
  submitPairGrant,
  type RelayFailure,
  type RelayFailureCode,
  type RelayPairingOptions,
  type RelayPairingOutcome,
} from './relay-pairing';
export {
  SecureChannelClient,
  pairMobileWithQr,
  type MobilePairingResult,
  type SecureChannelClientOptions,
} from './secure-channel';
export {
  FREEREIN_COLORS,
  FREEREIN_RADIUS,
  FREEREIN_SPACING,
  FREEREIN_TYPOGRAPHY,
  contrastRatio,
  relativeLuminance,
} from './design-tokens';
export {
  ActivityFeedStore,
  parseAnsiSegments,
  stripAnsi,
  type ActivityEventKind,
  type AgentActivityEvent,
  type AgentCapabilityInfo,
  type AgentSessionSummary,
  type AnsiSegment,
} from './agent-events';
export {
  QuestionTabsStore,
  type AgentQuestion,
  type QuestionDraft,
  type QuestionInputMode,
  type QuestionOption,
  type QuestionStatus,
  type QuestionSubmissionPayload,
  type QuestionValidationResult,
} from './questions';
export {PendingApprovalsStore, describeApprovalEnd, describeClaudeStop, type ApprovalEndStatus, type PendingApproval} from './approvals';
export {
  DEFAULT_NOTIFICATION_PREFERENCES,
  buildActionableNotification,
  describeConnectionStatus,
  type ActionableNotification,
  type DiscoveredHost,
  type HumanConnectionState,
  type HumanConnectionStatus,
  type NotificationPreferences,
} from './connectivity-ux';
export {
  BridgeChatStore,
  buildCancelQueuedPromptRequest,
  buildListBridgedSessionsRequest,
  buildSessionHistoryRequest,
  buildStartBridgedSessionRequest,
  buildSubscribeSessionRequest,
  buildUnsubscribeSessionRequest,
  parseBridgePayload,
  type BridgeInboundPayload,
  type BridgeProviderInfo,
  type BridgedRunState,
  type BridgedSessionSummary,
  type BridgedSessionsPayload,
  type ChatBatchDeltaPayload,
  type ChatHistoryPayload,
  type ChatItemDeltaPayload,
  type ChatItemKind,
  type ChatItemRole,
  type ChatTranscriptItem,
  type QueueStatePayload,
  type QueuedPromptInfo,
  type SessionUpdatedPayload,
} from './bridge-chat';
export {
  parseMarkdownBlocks,
  parseMarkdownInlines,
  type AlertKind,
  type MarkdownBlock,
  type MarkdownInline,
  type MarkdownListItem,
} from './markdown-parser';
export {EncryptedKeyValueStore, type KeyValueBackend} from './secure-store';

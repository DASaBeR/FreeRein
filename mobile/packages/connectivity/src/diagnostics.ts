import {ProtocolErrorCode} from './errors';

/** User-facing diagnostic codes (protocol doc section 11). Mirrors DiagnosticCode.cs. */
export const DiagnosticCode = {
  ConnectTimeout: 'CONNECT_TIMEOUT',
  NoRoute: 'NO_ROUTE',
  RelayUnreachable: 'RELAY_UNREACHABLE',
  PeerOffline: 'PEER_OFFLINE',
  AuthFailed: 'AUTH_FAILED',
  DecryptFailed: 'DECRYPT_FAILED',
  PairingExpired: 'PAIRING_EXPIRED',
  DeviceRevoked: 'DEVICE_REVOKED',
  ProtocolVersion: 'PROTOCOL_VERSION',
  FirewallSuspected: 'FIREWALL_SUSPECTED',
  RateLimited: 'RATE_LIMITED',
} as const;
export type DiagnosticCode = (typeof DiagnosticCode)[keyof typeof DiagnosticCode];

export type EndpointKind = 'lan' | 'private_network' | 'relay';

export interface DiagnosticReport {
  readonly code: DiagnosticCode;
  readonly message: string;
}

export interface ConnectFailureContext {
  readonly endpointKind: EndpointKind;
  readonly outcome: 'timeout' | 'refused' | 'no_route' | 'protocol_error';
  readonly mdnsDiscovered?: boolean;
  readonly protocolError?: ProtocolErrorCode;
}

/** Constant user-facing messages (protocol doc section 11). Never contains secrets or peer input. */
export function diagnosticMessage(code: DiagnosticCode): string {
  switch (code) {
    case DiagnosticCode.ConnectTimeout:
      return "Your PC didn't respond. Check that it's on and FreeRein is running.";
    case DiagnosticCode.NoRoute:
      return 'No network route to your PC. Your VPN may block device-to-device traffic. Try the Relay.';
    case DiagnosticCode.RelayUnreachable:
      return "Can't reach your Relay server. Check the address and that it's running.";
    case DiagnosticCode.PeerOffline:
      return 'Your PC is offline on the Relay.';
    case DiagnosticCode.AuthFailed:
    case DiagnosticCode.DecryptFailed:
      return "Secure connection failed. The device identity didn't match.";
    case DiagnosticCode.PairingExpired:
      return 'This pairing code has expired. Generate a new QR code on your PC.';
    case DiagnosticCode.DeviceRevoked:
      return "This device's access was revoked. Pair again from your PC.";
    case DiagnosticCode.ProtocolVersion:
      return 'Your PC and phone run incompatible versions. Update FreeRein.';
    case DiagnosticCode.FirewallSuspected:
      return 'Connection refused. The Windows Firewall may be blocking FreeRein.';
    case DiagnosticCode.RateLimited:
      return 'Too many attempts. Wait a moment and try again.';
  }
}

/** Maps a wire protocol error to a user-facing diagnostic code, if one exists. */
export function fromProtocolError(code: ProtocolErrorCode): DiagnosticCode | undefined {
  switch (code) {
    case ProtocolErrorCode.NoRoute:
      return DiagnosticCode.NoRoute;
    case ProtocolErrorCode.RateLimited:
      return DiagnosticCode.RateLimited;
    case ProtocolErrorCode.DecryptFailed:
      return DiagnosticCode.DecryptFailed;
    case ProtocolErrorCode.AuthFailed:
    case ProtocolErrorCode.NotAuthorized:
      return DiagnosticCode.AuthFailed;
    case ProtocolErrorCode.ProtocolVersion:
      return DiagnosticCode.ProtocolVersion;
    case ProtocolErrorCode.DeviceRevoked:
      return DiagnosticCode.DeviceRevoked;
    case ProtocolErrorCode.PairingExpired:
      return DiagnosticCode.PairingExpired;
    default:
      return undefined;
  }
}

/**
 * Maps a connection attempt failure to a user-facing diagnostic.
 * When mDNS discovery succeeded and the TCP connect timed out, reports
 * "PC found but not reachable: check the PC firewall" (ADR-006, roadmap 2A).
 */
export function diagnoseConnectionFailure(ctx: ConnectFailureContext): DiagnosticReport {
  if (ctx.outcome === 'protocol_error' && ctx.protocolError !== undefined) {
    const mapped = fromProtocolError(ctx.protocolError) ?? DiagnosticCode.AuthFailed;
    return {code: mapped, message: diagnosticMessage(mapped)};
  }

  if (ctx.outcome === 'no_route') {
    return {code: DiagnosticCode.NoRoute, message: diagnosticMessage(DiagnosticCode.NoRoute)};
  }

  if (ctx.endpointKind === 'relay') {
    return {code: DiagnosticCode.RelayUnreachable, message: diagnosticMessage(DiagnosticCode.RelayUnreachable)};
  }

  if (ctx.outcome === 'timeout' && ctx.mdnsDiscovered) {
    return {
      code: DiagnosticCode.FirewallSuspected,
      message: 'PC found but not reachable: check the PC firewall',
    };
  }

  if (ctx.outcome === 'refused') {
    return {code: DiagnosticCode.FirewallSuspected, message: diagnosticMessage(DiagnosticCode.FirewallSuspected)};
  }

  return {code: DiagnosticCode.ConnectTimeout, message: diagnosticMessage(DiagnosticCode.ConnectTimeout)};
}

export type LinkQualityLevel = 'unknown' | 'good' | 'slow_or_lossy' | 'unreachable';

/** User-facing status text for LinkQuality (ADR-012, ADR-013, roadmap 3A). */
export function linkQualityMessage(quality: LinkQualityLevel): string {
  switch (quality) {
    case 'good':
      return 'Connected.';
    case 'slow_or_lossy':
      return 'Connected, but the network is losing packets.';
    case 'unreachable':
      return 'Connection unreachable.';
    case 'unknown':
      return 'Checking connection quality...';
  }
}

export interface DiagnosticHint {
  readonly code: 'MESH_VPN_UNAVAILABLE' | 'PORT_FORWARDING_EXPOSURE';
  readonly title: string;
  readonly message: string;
  readonly suggestedAction: string;
}

/** Warning shown when configuring a port-forwarded direct endpoint (overview §5, roadmap 3B). */
export function portForwardingWarning(): DiagnosticHint {
  return {
    code: 'PORT_FORWARDING_EXPOSURE',
    title: 'Port forwarding exposes your PC listener to the internet',
    message:
      'Forwarding a router port makes the FreeRein pre-authentication listener reachable from the public internet. Only paired Noise KK keys are accepted, with strict pre-auth rate and size limits.',
    suggestedAction: 'Prefer a private network (Mode B, such as WireGuard) or your self-hosted Relay (Mode C).',
  };
}

/**
 * Hint shown when no private-network address is detected or the user reports a mesh VPN cannot sign in
 * (Phase 0.5 spike finding: some networks block vendor control servers such as Tailscale).
 */
export function meshVpnUnavailableHint(
  reason: 'not_detected' | 'sign_in_failed' | 'installed_not_connected' = 'not_detected',
): DiagnosticHint {
  const lead =
    reason === 'sign_in_failed'
      ? 'Your mesh VPN could not sign in.'
      : reason === 'installed_not_connected'
        ? 'Your mesh VPN adapter is installed but not connected.'
        : 'No connected private-network address was detected.';

  return {
    code: 'MESH_VPN_UNAVAILABLE',
    title: 'Private network / mesh VPN unavailable',
    message:
      `${lead} Some networks block vendor mesh-VPN control servers (seen with Tailscale). FreeRein never modifies VPN settings.`,
    suggestedAction: 'Use your self-hosted Relay (Mode C) or a self-hosted WireGuard server.',
  };
}

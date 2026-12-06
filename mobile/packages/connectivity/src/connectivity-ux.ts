import type {ConnectionState, LinkQuality} from './connection';
import {DiagnosticCode, type DiagnosticReport, type EndpointKind} from './diagnostics';

export type HumanConnectionState =
  | 'connected'
  | 'connecting'
  | 'reconnecting'
  | 'host_offline'
  | 'connection_interrupted'
  | 'auth_required'
  | 'pairing_expired'
  | 'needs_attention';

export interface HumanConnectionStatus {
  readonly state: HumanConnectionState;
  readonly label: string;
  readonly tone: 'success' | 'info' | 'warning' | 'error' | 'neutral';
  readonly headline: string;
  readonly explanation: string;
  readonly recommendedAction: string;
  readonly modeHumanLabel: string;
}

export interface DiscoveredHost {
  readonly name: string;
  readonly host: string;
  readonly port: number;
  readonly url: string;
  readonly discoveredAtMs: number;
}

export interface NotificationPreferences {
  readonly notifyOnQuestion: boolean;
  readonly notifyOnApproval: boolean;
  readonly notifyOnCompletion: boolean;
  readonly notifyOnError: boolean;
  readonly notifyOnDisconnect: boolean;
  readonly hideSensitiveContent: boolean;
  readonly unansweredReminderSeconds: number;
}

export const DEFAULT_NOTIFICATION_PREFERENCES: NotificationPreferences = {
  notifyOnQuestion: true,
  notifyOnApproval: true,
  notifyOnCompletion: true,
  notifyOnError: true,
  notifyOnDisconnect: true,
  hideSensitiveContent: true,
  unansweredReminderSeconds: 120,
};

export interface ActionableNotification {
  readonly id: string;
  readonly category: 'question' | 'approval' | 'completed' | 'error' | 'disconnected';
  readonly title: string;
  readonly body: string;
  readonly sessionId?: string;
  readonly questionId?: string;
  readonly deepLink: string;
  readonly createdAtIso: string;
}

/**
 * Translates low-level connection states and diagnostic codes into plain, human-friendly guidance
 * so ordinary users understand what happened and what to do next without reading logs.
 */
export function describeConnectionStatus(params: {
  connected: boolean;
  connecting?: boolean;
  reconnecting?: boolean;
  hasPairedHost: boolean;
  networkAvailable: boolean;
  activeEndpointKind?: EndpointKind;
  quality?: LinkQuality;
  connectionState?: ConnectionState;
  lastDiagnostic?: DiagnosticReport;
  needsBiometricUnlock?: boolean;
}): HumanConnectionStatus {
  const modeHumanLabel =
    params.activeEndpointKind === 'lan'
      ? 'Local Wi-Fi'
      : params.activeEndpointKind === 'private_network'
        ? 'Private Network'
        : params.activeEndpointKind === 'relay'
          ? 'Self-Hosted Relay'
          : 'Not connected';

  if (params.connected) {
    if (params.needsBiometricUnlock) {
      return {
        state: 'auth_required',
        label: 'Unlock required',
        tone: 'warning',
        headline: 'Unlock to send commands',
        explanation: 'Your computer is connected. Confirm with biometrics or your device PIN before sending actions.',
        recommendedAction: 'Tap Unlock to continue controlling your agent.',
        modeHumanLabel,
      };
    }
    if (params.quality === 'slow_or_lossy') {
      return {
        state: 'connected',
        label: 'Connected (slow)',
        tone: 'warning',
        headline: `Connected via ${modeHumanLabel}`,
        explanation: 'Your connection is active, but the network is currently slow or dropping packets.',
        recommendedAction: 'Your session is safe — FreeRein will resume automatically if the network switches.',
        modeHumanLabel,
      };
    }
    return {
      state: 'connected',
      label: 'Connected',
      tone: 'success',
      headline: `Connected via ${modeHumanLabel}`,
      explanation: 'End-to-end encrypted link to your computer is healthy.',
      recommendedAction: 'Monitor live agent activity or answer any pending questions.',
      modeHumanLabel,
    };
  }

  if (params.reconnecting) {
    return {
      state: 'reconnecting',
      label: 'Reconnecting',
      tone: 'info',
      headline: 'Reconnecting to your computer...',
      explanation: 'Your network changed or briefly dropped. FreeRein is restoring your session automatically.',
      recommendedAction: 'Wait a moment — your drafts and session history are preserved.',
      modeHumanLabel,
    };
  }

  if (params.connecting) {
    return {
      state: 'connecting',
      label: 'Connecting',
      tone: 'info',
      headline: 'Connecting to your computer...',
      explanation: 'Verifying your paired computer identity and establishing an encrypted channel.',
      recommendedAction: 'Make sure FreeRein Companion is open on your computer.',
      modeHumanLabel,
    };
  }

  if (!params.networkAvailable) {
    return {
      state: 'connection_interrupted',
      label: 'Connection interrupted',
      tone: 'warning',
      headline: 'Your phone is offline',
      explanation: 'No Wi-Fi or mobile data connection is currently available.',
      recommendedAction: 'Reconnect to Wi-Fi or mobile data and FreeRein will reconnect automatically.',
      modeHumanLabel,
    };
  }

  const diag = params.lastDiagnostic?.code;
  if (diag === DiagnosticCode.PairingExpired) {
    return {
      state: 'pairing_expired',
      label: 'Pairing expired',
      tone: 'warning',
      headline: 'That pairing code expired',
      explanation: 'Pairing codes stay valid for 2 minutes for your security.',
      recommendedAction: 'Generate a fresh QR code on your computer and scan it again.',
      modeHumanLabel,
    };
  }

  if (diag === DiagnosticCode.DeviceRevoked || diag === DiagnosticCode.AuthFailed || diag === DiagnosticCode.DecryptFailed) {
    return {
      state: 'auth_required',
      label: 'Authentication required',
      tone: 'error',
      headline: diag === DiagnosticCode.DeviceRevoked ? 'Device access was revoked' : 'Security check failed',
      explanation:
        diag === DiagnosticCode.DeviceRevoked
          ? 'This phone was removed from your computer’s trusted devices list.'
          : 'The device security keys did not match your paired computer.',
      recommendedAction: 'Pair this phone again from FreeRein on your computer.',
      modeHumanLabel,
    };
  }

  if (diag === DiagnosticCode.FirewallSuspected || diag === DiagnosticCode.NoRoute || diag === DiagnosticCode.RelayUnreachable) {
    return {
      state: 'needs_attention',
      label: 'Needs attention',
      tone: 'warning',
      headline:
        diag === DiagnosticCode.FirewallSuspected
          ? 'Your computer’s firewall may be blocking FreeRein'
          : diag === DiagnosticCode.NoRoute
            ? 'No direct path between phone and computer'
            : 'Could not reach your self-hosted Relay',
      explanation: params.lastDiagnostic!.message,
      recommendedAction:
        diag === DiagnosticCode.FirewallSuspected
          ? 'Open Connectivity Diagnostics on your computer to check Windows Firewall.'
          : 'Join the same Wi-Fi network, connect your private VPN, or configure your self-hosted Relay.',
      modeHumanLabel,
    };
  }

  if (!params.hasPairedHost) {
    return {
      state: 'needs_attention',
      label: 'Not set up',
      tone: 'neutral',
      headline: 'Pair your computer to get started',
      explanation: 'FreeRein connects directly to the coding agents running on your own computer.',
      recommendedAction: 'Open FreeRein on your computer and scan the QR code.',
      modeHumanLabel,
    };
  }

  return {
    state: 'host_offline',
    label: 'Computer offline',
    tone: 'neutral',
    headline: 'Your computer appears offline or asleep',
    explanation: 'FreeRein could not reach your paired computer. It may be asleep, turned off, or on a different Wi-Fi network.',
    recommendedAction: 'Wake your computer, check that FreeRein Companion is running, then tap Reconnect.',
    modeHumanLabel,
  };
}

/**
 * Creates a privacy-respecting actionable notification payload with a deep link to the exact session and question tab.
 */
export function buildActionableNotification(
  prefs: NotificationPreferences,
  input: {
    id: string;
    category: ActionableNotification['category'];
    sessionId?: string;
    sessionTitle?: string;
    questionId?: string;
    questionTabLabel?: string;
    sensitiveDetail?: string;
    nowIso?: string;
  },
): ActionableNotification | null {
  const allowed =
    (input.category === 'question' && prefs.notifyOnQuestion) ||
    (input.category === 'approval' && prefs.notifyOnApproval) ||
    (input.category === 'completed' && prefs.notifyOnCompletion) ||
    (input.category === 'error' && prefs.notifyOnError) ||
    (input.category === 'disconnected' && prefs.notifyOnDisconnect);

  if (!allowed) {
    return null;
  }

  const sessionLabel = input.sessionTitle || 'your agent';
  const hide = prefs.hideSensitiveContent;
  const deepLink =
    input.category === 'question' && input.sessionId && input.questionId
      ? `freerein://session/${encodeURIComponent(input.sessionId)}/question/${encodeURIComponent(input.questionId)}`
      : input.sessionId
        ? `freerein://session/${encodeURIComponent(input.sessionId)}`
        : 'freerein://connect';

  let title = 'FreeRein update';
  let body = 'Open FreeRein to view your session.';

  if (input.category === 'question') {
    title = 'Agent is waiting for your answer';
    body = hide
      ? `Tap to answer a pending question in ${sessionLabel}.`
      : `${input.questionTabLabel ?? 'Question'}: ${input.sensitiveDetail ?? 'Tap to respond.'}`;
  } else if (input.category === 'approval') {
    title = 'Permission approval needed';
    body = hide
      ? `${sessionLabel} needs your explicit approval to continue.`
      : `${sessionLabel}: ${input.sensitiveDetail ?? 'Review permission request.'}`;
  } else if (input.category === 'completed') {
    title = 'Agent finished its task';
    body = `${sessionLabel} has completed and is ready for review.`;
  } else if (input.category === 'error') {
    title = 'Agent needs attention';
    body = hide
      ? `${sessionLabel} encountered an error.`
      : `${sessionLabel}: ${input.sensitiveDetail ?? 'An error occurred.'}`;
  } else if (input.category === 'disconnected') {
    title = 'Connection to your computer dropped';
    body = 'FreeRein will reconnect automatically when your computer is reachable.';
  }

  return {
    id: input.id,
    category: input.category,
    title,
    body,
    ...(input.sessionId !== undefined ? {sessionId: input.sessionId} : {}),
    ...(input.questionId !== undefined ? {questionId: input.questionId} : {}),
    deepLink,
    createdAtIso: input.nowIso ?? new Date().toISOString(),
  };
}

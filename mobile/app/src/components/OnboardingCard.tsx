import React from 'react';
import {StyleSheet, Text, TextInput, TouchableOpacity, View} from 'react-native';
import {FREEREIN_COLORS as C, FREEREIN_RADIUS as R, type DiscoveredHost} from '@freerein/connectivity';

interface OnboardingCardProps {
  qrInput: string;
  onChangeQrInput: (val: string) => void;
  onPair: () => void;
  /** Opens the in-app camera scanner for the PC pairing QR. */
  onScanQr: () => void;
  discoveredHosts: readonly DiscoveredHost[];
  statusMessage: string;
  connecting: boolean;
}

export function OnboardingCard({
  qrInput,
  onChangeQrInput,
  onPair,
  onScanQr,
  discoveredHosts,
  statusMessage,
  connecting,
}: OnboardingCardProps) {
  return (
    <View style={styles.wrap}>
      <View style={styles.heroCard}>
        <Text style={styles.kicker}>WELCOME TO FREEREIN</Text>
        <Text style={styles.title}>Control your computer’s coding agents from your phone</Text>
        <Text style={styles.body}>
          Your code and prompts stay strictly between your phone and your computer — no third-party cloud required.
        </Text>

        <View style={styles.stepList}>
          <Text style={styles.step}>1. Open FreeRein Companion on your computer.</Text>
          <Text style={styles.step}>2. Click “Show Pairing QR” and scan it with your camera.</Text>
          <Text style={styles.step}>3. Confirm the matching 6-digit code on both screens.</Text>
        </View>
      </View>

      {discoveredHosts.length > 0 ? (
        <View style={styles.card}>
          <Text style={styles.cardTitle}>Computers found on your Wi-Fi</Text>
          <Text style={styles.hint}>
            FreeRein detected {discoveredHosts.length} computer(s) nearby. Scan the QR code shown on that computer to pair securely.
          </Text>
          {discoveredHosts.map(h => (
            <View key={h.url} style={styles.hostRow}>
              <View style={styles.hostDot} />
              <Text style={styles.hostName}>{h.name}</Text>
              <Text style={styles.hostBadge}>Nearby</Text>
            </View>
          ))}
        </View>
      ) : null}

      <View style={styles.card}>
        <Text style={styles.cardTitle}>Pair with QR or One-Time Link</Text>
        <Text style={styles.hint}>
          On your computer, click “Show Pairing QR” in the FreeRein Companion, then tap Scan QR code below. If your camera isn’t handy, copy the one-time pairing link on your computer and paste it instead.
        </Text>
        <TouchableOpacity
          style={[styles.primaryBtn, connecting && styles.btnDisabled]}
          disabled={connecting}
          onPress={onScanQr}
          accessibilityRole="button"
          accessibilityLabel="Scan QR code">
          <Text style={styles.primaryBtnText}>Scan QR code</Text>
        </TouchableOpacity>
        <TextInput
          style={styles.input}
          multiline
          placeholder="Paste one-time freerein://pair?… link"
          placeholderTextColor={C.textSecondary}
          value={qrInput}
          onChangeText={onChangeQrInput}
          autoCapitalize="none"
          accessibilityLabel="Pairing link"
        />
        <TouchableOpacity
          style={[styles.primaryBtn, (!qrInput.trim() || connecting) && styles.btnDisabled]}
          disabled={!qrInput.trim() || connecting}
          onPress={onPair}
          accessibilityRole="button">
          <Text style={styles.primaryBtnText}>{connecting ? 'Pairing…' : 'Connect & Verify Code'}</Text>
        </TouchableOpacity>
        {statusMessage ? <Text style={styles.status}>{statusMessage}</Text> : null}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  wrap: {gap: 14},
  heroCard: {
    backgroundColor: C.jadeSoft,
    borderColor: '#BDD8CB',
    borderWidth: 1,
    borderRadius: R.lg,
    padding: 16,
    gap: 8,
  },
  kicker: {fontSize: 11, fontWeight: '800', letterSpacing: 1, color: C.jade},
  title: {fontSize: 19, fontWeight: '700', color: C.textPrimary, lineHeight: 25},
  body: {fontSize: 14, color: C.textSecondary, lineHeight: 20},
  stepList: {gap: 4, marginTop: 4},
  step: {fontSize: 13.5, fontWeight: '600', color: C.textPrimary},
  card: {
    backgroundColor: C.surfacePrimary,
    borderColor: C.border,
    borderWidth: 1,
    borderRadius: R.lg,
    padding: 16,
    gap: 10,
  },
  cardTitle: {fontSize: 16, fontWeight: '700', color: C.textPrimary},
  hint: {fontSize: 13, color: C.textSecondary, lineHeight: 19},
  hostRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    padding: 10,
    borderRadius: R.md,
    backgroundColor: C.bgMain,
    borderWidth: 1,
    borderColor: C.border,
  },
  hostDot: {width: 8, height: 8, borderRadius: 4, backgroundColor: C.success},
  hostName: {fontSize: 14, fontWeight: '600', color: C.textPrimary, flex: 1},
  hostBadge: {fontSize: 12, fontWeight: '700', color: C.jade},
  input: {
    minHeight: 74,
    borderRadius: R.md,
    borderWidth: 1,
    borderColor: C.borderStrong,
    backgroundColor: C.bgMain,
    color: C.textPrimary,
    padding: 10,
    fontSize: 13.5,
    textAlignVertical: 'top',
  },
  primaryBtn: {
    backgroundColor: C.jade,
    borderRadius: R.md,
    minHeight: 44,
    alignItems: 'center',
    justifyContent: 'center',
    paddingHorizontal: 16,
  },
  btnDisabled: {opacity: 0.5},
  primaryBtnText: {color: C.jadeTextOnFill, fontSize: 14, fontWeight: '700'},
  status: {fontSize: 13, color: C.coralText, fontWeight: '600'},
});


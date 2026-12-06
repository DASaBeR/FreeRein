import React, {useCallback, useEffect, useRef, useState} from 'react';
import {Modal, PermissionsAndroid, Platform, StyleSheet, Text, TouchableOpacity, View} from 'react-native';
import {Camera, CameraType} from 'react-native-camera-kit';
import {FREEREIN_RADIUS as R} from '@freerein/connectivity';

const PAIR_PREFIX = 'freerein://pair?';

interface QrScannerModalProps {
  visible: boolean;
  onClose: () => void;
  /** Called once with a `freerein://pair?…` link read from the PC Companion QR code. */
  onScanned: (pairingUri: string) => void;
}

type PermissionState = 'asking' | 'granted' | 'denied';

/** In-app camera scanner for the one-time pairing QR shown by the PC Companion. */
export function QrScannerModal({visible, onClose, onScanned}: QrScannerModalProps) {
  const [permission, setPermission] = useState<PermissionState>('asking');
  const [hint, setHint] = useState('');
  const handled = useRef(false);

  useEffect(() => {
    if (!visible) {
      return;
    }
    handled.current = false;
    setHint('');
    setPermission('asking');
    if (Platform.OS !== 'android') {
      setPermission('granted');
      return;
    }
    let cancelled = false;
    PermissionsAndroid.request(PermissionsAndroid.PERMISSIONS.CAMERA, {
      title: 'Camera access',
      message: 'FreeRein uses the camera only to scan the pairing QR code shown on your computer.',
      buttonPositive: 'Allow',
      buttonNegative: 'Not now',
    })
      .then(result => {
        if (!cancelled) {
          setPermission(result === PermissionsAndroid.RESULTS.GRANTED ? 'granted' : 'denied');
        }
      })
      .catch(() => {
        if (!cancelled) {
          setPermission('denied');
        }
      });
    return () => {
      cancelled = true;
    };
  }, [visible]);

  const onReadCode = useCallback(
    (event: {nativeEvent: {codeStringValue: string}}) => {
      if (handled.current) {
        return;
      }
      const value = event.nativeEvent.codeStringValue?.trim() ?? '';
      if (!value.startsWith(PAIR_PREFIX)) {
        setHint('That is not a FreeRein pairing code. Scan the QR shown by the FreeRein Companion on your computer.');
        return;
      }
      handled.current = true;
      onScanned(value);
    },
    [onScanned],
  );

  return (
    <Modal visible={visible} animationType="slide" onRequestClose={onClose} statusBarTranslucent>
      <View style={styles.screen}>
        {permission === 'granted' ? (
          <Camera
            style={StyleSheet.absoluteFill}
            cameraType={CameraType.Back}
            scanBarcode
            // No native scan frame: it only accepts codes fully inside a small 300x150 box, which a dense pairing
            // QR can never fit. Scan the whole camera image and show our own aiming guide instead.
            showFrame={false}
            scanThrottleDelay={300}
            onReadCode={onReadCode}
            onError={() => setHint('The camera could not start. Close this screen and try again, or paste the pairing link instead.')}
          />
        ) : null}

        {permission === 'granted' ? (
          <View style={styles.guideWrap} pointerEvents="none">
            <View style={styles.guide} />
          </View>
        ) : null}

        <View style={styles.topBar} pointerEvents="box-none">
          <Text style={styles.title}>Scan the pairing QR code</Text>
          <Text style={styles.sub}>
            {permission === 'denied'
              ? 'Camera permission was denied. Allow it in Android Settings, or paste the one-time link instead.'
              : permission === 'asking'
                ? 'Waiting for camera permission…'
                : 'Hold the phone 20–30 cm from your computer screen so the whole QR code is in view and sharp. Make the QR bigger on the PC if needed.'}
          </Text>
          {hint ? <Text style={styles.hint}>{hint}</Text> : null}
        </View>

        <TouchableOpacity style={styles.closeBtn} onPress={onClose} accessibilityRole="button">
          <Text style={styles.closeText}>Cancel</Text>
        </TouchableOpacity>
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  screen: {flex: 1, backgroundColor: '#000'},
  topBar: {
    position: 'absolute',
    top: 0,
    left: 0,
    right: 0,
    paddingTop: 48,
    paddingHorizontal: 20,
    paddingBottom: 16,
    backgroundColor: 'rgba(0,0,0,0.55)',
    gap: 6,
  },
  title: {color: '#fff', fontSize: 18, fontWeight: '700'},
  sub: {color: '#E8E8E8', fontSize: 14, lineHeight: 20},
  hint: {color: '#FFD28A', fontSize: 14, lineHeight: 20},
  guideWrap: {position: 'absolute', top: 0, left: 0, right: 0, bottom: 0, alignItems: 'center', justifyContent: 'center'},
  guide: {
    width: '78%',
    aspectRatio: 1,
    borderRadius: R.lg,
    borderWidth: 3,
    borderColor: 'rgba(255,255,255,0.85)',
  },
  closeBtn: {
    position: 'absolute',
    bottom: 36,
    alignSelf: 'center',
    backgroundColor: '#fff',
    borderRadius: R.lg,
    paddingVertical: 12,
    paddingHorizontal: 32,
  },
  closeText: {color: '#111', fontSize: 16, fontWeight: '600'},
});

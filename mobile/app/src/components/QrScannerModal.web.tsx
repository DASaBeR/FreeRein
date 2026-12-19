import React, {useEffect, useRef, useState} from 'react';
import {Modal, StyleSheet, Text, TouchableOpacity, View} from 'react-native';
import jsQR from 'jsqr';
import {FREEREIN_RADIUS as R, normalizePairingLink} from '@freerein/connectivity';

interface QrScannerModalProps {
  visible: boolean;
  onClose: () => void;
  /** Called once with the pairing link (normalized to `freerein://pair?…`) read from the PC Companion QR code. */
  onScanned: (pairingUri: string) => void;
}

/**
 * Browser camera scanner for the PC's pairing QR (remote access plan 11): getUserMedia + jsQR, decoded locally; no
 * frame ever leaves the page. On an iPhone the system Camera app can also open the QR's https link directly.
 */
export function QrScannerModal({visible, onClose, onScanned}: QrScannerModalProps) {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const [message, setMessage] = useState('Starting the camera…');
  const [hint, setHint] = useState('');

  useEffect(() => {
    if (!visible) {
      return;
    }
    let stream: MediaStream | null = null;
    let raf = 0;
    let done = false;
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d', {willReadFrequently: true});

    const tick = () => {
      const video = videoRef.current;
      if (done || !video || !ctx) return;
      if (video.readyState >= video.HAVE_ENOUGH_DATA && video.videoWidth > 0) {
        // Downscale large frames: decoding stays fast and a dense QR still has enough pixels per module.
        const scale = Math.min(1, 1280 / Math.max(video.videoWidth, video.videoHeight));
        canvas.width = Math.round(video.videoWidth * scale);
        canvas.height = Math.round(video.videoHeight * scale);
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(img.data, img.width, img.height, {inversionAttempts: 'dontInvert'});
        if (code?.data) {
          const link = normalizePairingLink(code.data);
          if (link) {
            done = true;
            onScanned(link);
            return;
          }
          setHint('That is not a FreeRein pairing code. Scan the QR shown by the FreeRein Companion on your computer.');
        }
      }
      raf = requestAnimationFrame(tick);
    };

    navigator.mediaDevices
      ?.getUserMedia({video: {facingMode: {ideal: 'environment'}, width: {ideal: 1920}, height: {ideal: 1080}}, audio: false})
      .then(async s => {
        if (done) {
          s.getTracks().forEach(t => t.stop());
          return;
        }
        stream = s;
        const video = videoRef.current;
        if (video) {
          video.srcObject = s;
          await video.play().catch(() => {});
        }
        setMessage('Point the camera at the QR code on your computer screen, about 20–30 cm away.');
        raf = requestAnimationFrame(tick);
      })
      .catch(() => {
        setMessage('The camera is not available. Allow camera access for this site, or paste the pairing link instead.');
      }) ?? setMessage('This browser has no camera access. Paste the pairing link instead.');

    return () => {
      done = true;
      cancelAnimationFrame(raf);
      stream?.getTracks().forEach(t => t.stop());
    };
  }, [visible, onScanned]);

  return (
    <Modal visible={visible} animationType="slide" onRequestClose={onClose}>
      <View style={styles.screen}>
        <video ref={videoRef} playsInline muted style={videoStyle} />
        <View style={styles.guideWrap} pointerEvents="none">
          <View style={styles.guide} />
        </View>
        <View style={styles.topBar}>
          <Text style={styles.title}>Scan the pairing QR code</Text>
          <Text style={styles.sub}>{message}</Text>
          {hint ? <Text style={styles.hint}>{hint}</Text> : null}
        </View>
        <TouchableOpacity style={styles.closeBtn} onPress={onClose} accessibilityRole="button">
          <Text style={styles.closeText}>Cancel</Text>
        </TouchableOpacity>
      </View>
    </Modal>
  );
}

const videoStyle: React.CSSProperties = {position: 'absolute', inset: 0, width: '100%', height: '100%', objectFit: 'cover'};

const styles = StyleSheet.create({
  screen: {flex: 1, backgroundColor: '#000'},
  topBar: {
    position: 'absolute',
    top: 0,
    left: 0,
    right: 0,
    paddingTop: 24,
    paddingHorizontal: 20,
    paddingBottom: 16,
    backgroundColor: 'rgba(0,0,0,0.55)',
    gap: 6,
  },
  title: {color: '#fff', fontSize: 18, fontWeight: '700'},
  sub: {color: '#E8E8E8', fontSize: 14, lineHeight: 20},
  hint: {color: '#FFD28A', fontSize: 14, lineHeight: 20},
  guideWrap: {position: 'absolute', top: 0, left: 0, right: 0, bottom: 0, alignItems: 'center', justifyContent: 'center'},
  guide: {width: '78%', maxWidth: 420, aspectRatio: 1, borderRadius: R.lg, borderWidth: 3, borderColor: 'rgba(255,255,255,0.85)'},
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

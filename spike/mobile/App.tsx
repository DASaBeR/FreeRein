// FreeRein connectivity spike — Android test app (Phase 0.5). One screen, no styling ambitions.
import React, {useCallback, useEffect, useRef, useState} from 'react';
import {
  AppState,
  NativeEventEmitter,
  NativeModules,
  Pressable,
  ScrollView,
  StatusBar,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
} from 'react-native';
import {SafeAreaProvider, SafeAreaView} from 'react-native-safe-area-context';
import {SpikeConnection, Status, Target} from './src/connection';
import {runCryptoCheck} from './src/cryptoCheck';
import {reportLines, runGate} from './src/nativeGate';
import {noiseReportLines, runNoiseGate} from './src/noiseGate/run';

const {SpikeNet} = NativeModules;
const emitter = SpikeNet ? new NativeEventEmitter(SpikeNet) : null;

/** Host part of ws(s)://host[:port]/..., with IPv6 brackets removed. */
function hostOf(u: string): string | null {
  const m = /^(?:wss?:\/\/)?(\[[^\]]+\]|[^/:?#]+)/i.exec(u.trim());
  return m ? m[1].replace(/^\[|\]$/g, '') : null;
}

type Found = {name: string; addresses: string[]; port: number};

const ts = () => new Date().toTimeString().slice(0, 8);

export default function App() {
  return (
    <SafeAreaProvider>
      <StatusBar barStyle="dark-content" />
      <SafeAreaView style={s.root}>
        <Spike />
      </SafeAreaView>
    </SafeAreaProvider>
  );
}

function Spike() {
  const [mode, setMode] = useState<'direct' | 'relay'>('direct');
  const [url, setUrl] = useState('ws://192.168.1.2:47321');
  const [room, setRoom] = useState('spike');
  const [pin, setPin] = useState('');
  const [auto, setAuto] = useState(true);
  const [status, setStatus] = useState<{s: Status; d?: string}>({s: 'idle'});
  const [net, setNet] = useState('');
  const [found, setFound] = useState<Found[]>([]);
  const [logs, setLogs] = useState<string[]>([]);

  const log = useCallback((m: string) => setLogs(l => [`${ts()} ${m}`, ...l].slice(0, 400)), []);
  const conn = useRef<SpikeConnection | null>(null);
  if (!conn.current) conn.current = new SpikeConnection(log, (st, d) => setStatus({s: st, d}));

  // Network info + change events (read-only)
  useEffect(() => {
    if (!SpikeNet || !emitter) {
      log('native module SpikeNet missing');
      return;
    }
    SpikeNet.getNetworkInfo().then((i: any) => setNet(`${i.active}\n${i.interfaces.join('\n')}`));
    SpikeNet.startNetworkWatch();
    const a = emitter.addListener('SpikeNetChange', (e: any) => {
      setNet(`${e.active}\n${e.interfaces.join('\n')}`);
      log(`network ${e.event}: ${e.network} (active ${e.active})`);
      if (e.event === 'available') conn.current?.networkAvailable();
      if (e.event !== 'lost') conn.current?.probeNow('network change');
    });
    const b = emitter.addListener('SpikeNsd', (e: any) => {
      if (e.event === 'resolved') {
        log(`mDNS resolved ${e.name} -> ${e.addresses.join(', ')}:${e.port}`);
        setFound(f => [...f.filter(x => x.name !== e.name), {name: e.name, addresses: e.addresses, port: e.port}]);
      } else if (e.event === 'lost') {
        setFound(f => f.filter(x => x.name !== e.name));
        log(`mDNS lost ${e.name}`);
      } else {
        log(`mDNS ${e.event}${e.name ? ' ' + e.name : ''}${e.detail ? ' ' + e.detail : ''}`);
      }
    });
    const c = AppState.addEventListener('change', st => {
      log(`app ${st}`);
      if (st === 'active') conn.current?.probeNow('app resumed');
    });
    return () => {
      a.remove();
      b.remove();
      c.remove();
    };
  }, [log]);

  useEffect(() => {
    if (conn.current) conn.current.autoReconnect = auto;
  }, [auto]);

  const connect = () => {
    const target: Target = mode === 'direct' ? {mode, url} : {mode, url, room};
    if (pin.trim()) {
      const host = hostOf(url);
      if (host) {
        SpikeNet?.setPins({[host]: pin.trim()});
        log(`pin set for ${host}`);
      } else {
        log('could not parse host for pin');
      }
    }
    conn.current!.connect(target);
  };

  const test = async () => {
    try {
      log('test: ' + (await conn.current!.runTest()));
    } catch (e) {
      log('test FAILED: ' + String(e));
    }
  };

  const crypto = () => {
    for (const r of runCryptoCheck()) log(`crypto ${r.ok ? 'PASS' : 'FAIL'} ${r.name}: ${r.detail}`);
  };

  const gate = (which: 'noble' | 'quickcrypto') => {
    log(`gate ${which}: running...`);
    // let the "running" line paint before the blocking measurement
    setTimeout(() => {
      try {
        for (const l of reportLines(runGate(which)).reverse()) log(l);
      } catch (e) {
        log(`gate ${which} crashed: ${String(e)}`);
      }
    }, 50);
  };

  const noise = (which: 'noble' | 'hybrid' | 'native-all') => {
    log(`noise ${which}: running...`);
    setTimeout(() => {
      try {
        for (const l of noiseReportLines(runNoiseGate(which)).reverse()) log(l);
      } catch (e) {
        log(`noise ${which} crashed: ${String(e)}`);
      }
    }, 50);
  };

  const discover = () => {
    setFound([]);
    SpikeNet?.startDiscovery('_freerein._tcp');
    setTimeout(() => SpikeNet?.stopDiscovery(), 15000);
  };

  const color = {pc_ready: '#1b7f3b', other: '#9a6700', bad: '#b42318'};
  const statusColor = status.s === 'pc-ready' ? color.pc_ready : status.s === 'closed' || status.s === 'backoff' ? color.bad : color.other;

  return (
    <ScrollView contentContainerStyle={s.pad} keyboardShouldPersistTaps="handled">
      <Text style={s.title}>FreeRein connectivity spike</Text>
      <Text style={[s.status, {color: statusColor}]}>
        {status.s}
        {status.d ? ` — ${status.d}` : ''}
      </Text>
      <Text style={s.small}>Phone network: {net}</Text>

      <View style={s.row}>
        <Btn label="Direct (LAN / VPN)" on={mode === 'direct'} onPress={() => setMode('direct')} />
        <Btn label="Relay" on={mode === 'relay'} onPress={() => setMode('relay')} />
      </View>

      <TextInput style={s.input} value={url} onChangeText={setUrl} autoCapitalize="none" autoCorrect={false}
        placeholder={mode === 'direct' ? 'ws://192.168.1.2:47321' : 'wss://relay.example.com'} />
      {mode === 'relay' && (
        <TextInput style={s.input} value={room} onChangeText={setRoom} autoCapitalize="none" placeholder="room code" />
      )}
      <TextInput style={s.input} value={pin} onChangeText={setPin} autoCapitalize="none" autoCorrect={false}
        placeholder="optional pin sha256/... (self-signed relay)" />

      <View style={s.row}>
        <Text>Auto-reconnect</Text>
        <Switch value={auto} onValueChange={setAuto} />
      </View>

      <View style={s.row}>
        <Btn label="Connect" onPress={connect} />
        <Btn label="Test" onPress={test} />
        <Btn label="Disconnect" onPress={() => conn.current!.disconnect()} />
      </View>
      <View style={s.row}>
        <Btn label="Discover (mDNS)" onPress={discover} />
        <Btn label="Crypto check" onPress={crypto} />
        <Btn label="Clear log" onPress={() => setLogs([])} />
      </View>
      <View style={s.row}>
        <Btn label="Gate: noble" onPress={() => gate('noble')} />
        <Btn label="Gate: quick-crypto" onPress={() => gate('quickcrypto')} />
        <Btn label="Noise: noble" onPress={() => noise('noble')} />
        <Btn label="Noise: hybrid" onPress={() => noise('hybrid')} />
        <Btn label="Noise: native-all" onPress={() => noise('native-all')} />
      </View>

      {found.map(f => (
        <View key={f.name} style={s.found}>
          <Text style={s.bold}>{f.name}</Text>
          {f.addresses.map(a => {
            const host = a.includes(':') ? `[${a}]` : a;
            return (
              <Pressable key={a} onPress={() => { setMode('direct'); setUrl(`ws://${host}:${f.port}`); }}>
                <Text style={s.link}>use ws://{host}:{f.port}</Text>
              </Pressable>
            );
          })}
        </View>
      ))}

      <View style={s.log}>
        {logs.map((l, i) => (
          <Text key={i} style={s.logLine} selectable>
            {l}
          </Text>
        ))}
      </View>
    </ScrollView>
  );
}

function Btn({label, onPress, on}: {label: string; onPress: () => void; on?: boolean}) {
  return (
    <Pressable onPress={onPress} style={({pressed}) => [s.btn, on && s.btnOn, pressed && s.btnPressed]}>
      <Text style={[s.btnText, on && s.btnTextOn]}>{label}</Text>
    </Pressable>
  );
}

const s = StyleSheet.create({
  root: {flex: 1, backgroundColor: '#fff'},
  pad: {padding: 12, gap: 8},
  title: {fontSize: 18, fontWeight: '600'},
  status: {fontSize: 16, fontWeight: '600'},
  small: {fontSize: 11, color: '#555'},
  row: {flexDirection: 'row', gap: 8, alignItems: 'center', flexWrap: 'wrap'},
  input: {borderWidth: 1, borderColor: '#ccc', borderRadius: 6, padding: 8, fontFamily: 'monospace'},
  btn: {borderWidth: 1, borderColor: '#888', borderRadius: 6, paddingVertical: 8, paddingHorizontal: 10},
  btnOn: {backgroundColor: '#222', borderColor: '#222'},
  btnPressed: {opacity: 0.6},
  btnText: {color: '#222'},
  btnTextOn: {color: '#fff'},
  found: {borderWidth: 1, borderColor: '#ddd', borderRadius: 6, padding: 8},
  bold: {fontWeight: '600'},
  link: {color: '#0b5cad', paddingVertical: 4},
  log: {borderTopWidth: 1, borderColor: '#eee', paddingTop: 6},
  logLine: {fontFamily: 'monospace', fontSize: 11},
});

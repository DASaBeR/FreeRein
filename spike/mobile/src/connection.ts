// Spike connection: one WebSocket to the PC (direct) or via the Relay, with heartbeat + auto-reconnect.
// Wire format matches spike/Spike.Common/Ws.cs: JSON text frames with "t", binary echoed verbatim.

export type Target =
  | {mode: 'direct'; url: string}
  | {mode: 'relay'; url: string; room: string};

export type Status = 'idle' | 'connecting' | 'transport-open' | 'pc-ready' | 'closed' | 'backoff';

type Pending = {resolve: (data: unknown) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout>};

const HEARTBEAT_MS = 10_000;
const HEARTBEAT_TIMEOUT_MS = 8_000;

export function buildUrl(t: Target): string {
  let base = t.url.trim().replace(/\/+$/, '');
  if (!/^wss?:\/\//i.test(base)) base = 'ws://' + base;
  if (t.mode === 'direct') return /\/ws$/.test(base) ? base : base + '/ws';
  const b = /\/ws$/.test(base) ? base : base + '/ws';
  return `${b}?room=${encodeURIComponent(t.room)}&role=mobile`;
}

export class SpikeConnection {
  status: Status = 'idle';
  private ws?: WebSocket;
  private target?: Target;
  private userClosed = false;
  private attempt = 0;
  private lostAt?: number;
  private reconnectTimer?: ReturnType<typeof setTimeout>;
  private heartbeatTimer?: ReturnType<typeof setInterval>;
  private seq = 0;
  private pending = new Map<string, Pending>();
  /** Bulk transfers in flight. Heartbeats share the socket and queue behind them (head-of-line blocking),
   *  so a late heartbeat during a transfer is logged instead of dropping a busy-but-alive link. */
  private bulkInFlight = 0;
  autoReconnect = true;

  constructor(
    private log: (msg: string) => void,
    private onStatus: (s: Status, detail?: string) => void,
  ) {}

  private setStatus(s: Status, detail?: string) {
    this.status = s;
    this.onStatus(s, detail);
  }

  connect(target: Target) {
    this.disconnect();
    this.userClosed = false;
    this.target = target;
    this.attempt = 0;
    this.open();
  }

  disconnect() {
    this.userClosed = true;
    clearTimeout(this.reconnectTimer);
    this.stopHeartbeat();
    this.ws?.close(1000, 'user');
    this.ws = undefined;
    this.failPending('disconnected');
    if (this.status !== 'idle') this.setStatus('closed', 'user');
  }

  /** Force-close the socket without the user flag (simulates a network failure; triggers reconnect). */
  private dropForReconnect(reason: string) {
    if (!this.ws) return; // already dropped (e.g. resume probe and heartbeat both failed)
    this.log(`dropping connection: ${reason}`);
    const ws = this.ws;
    this.ws = undefined;
    ws?.close(4000, reason);
    this.handleClosed(4000, reason);
  }

  private open() {
    if (!this.target) return;
    const url = buildUrl(this.target);
    const t0 = Date.now();
    this.attempt++;
    this.setStatus('connecting', url);
    this.log(`connecting (attempt ${this.attempt}) ${url}`);

    let ws: WebSocket;
    try {
      ws = new WebSocket(url);
    } catch (e) {
      this.log(`WebSocket ctor failed: ${String(e)}`);
      this.scheduleReconnect();
      return;
    }
    (ws as any).binaryType = 'arraybuffer';
    this.ws = ws;

    ws.onopen = () => {
      if (this.ws !== ws) return;
      const recovered = this.lostAt ? ` — recovered ${((Date.now() - this.lostAt) / 1000).toFixed(1)} s after loss` : '';
      this.log(`transport open in ${Date.now() - t0} ms${recovered}`);
      this.lostAt = undefined;
      this.attempt = 0;
      this.setStatus('transport-open');
      this.startHeartbeat();
    };

    ws.onmessage = ev => {
      if (this.ws !== ws) return;
      if (typeof ev.data !== 'string') {
        this.settle('binary', ev.data);
        return;
      }
      let msg: any;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        this.log(`non-JSON text: ${String(ev.data).slice(0, 80)}`);
        return;
      }
      switch (msg.t) {
        case 'relay':
          this.log(`relay: ${msg.event}`);
          if (msg.event === 'peer-left' || msg.event === 'peer-offline') this.setStatus('transport-open', 'PC not in room');
          break;
        case 'hello':
          this.log(`hello from PC "${msg.name}" via ${msg.via}`);
          this.setStatus('pc-ready', `${msg.name} via ${msg.via}`);
          break;
        default:
          this.settle(`${msg.t}:${msg.seq}`, msg);
      }
    };

    ws.onerror = (ev: any) => {
      if (this.ws !== ws) return;
      this.log(`error: ${ev?.message ?? 'unknown'}`);
    };

    ws.onclose = ev => {
      if (this.ws !== ws) return;
      this.ws = undefined;
      this.handleClosed(ev.code ?? 0, ev.reason ?? '');
    };
  }

  private handleClosed(code: number, reason: string) {
    this.stopHeartbeat();
    this.failPending('closed');
    this.log(`closed code=${code} ${reason ?? ''}`);
    this.setStatus('closed', `code ${code}`);
    if (!this.userClosed) {
      this.lostAt ??= Date.now();
      this.scheduleReconnect();
    }
  }

  private scheduleReconnect() {
    if (!this.autoReconnect || this.userClosed) return;
    const base = Math.min(30_000, 1000 * 2 ** Math.min(this.attempt, 5));
    const delay = base + Math.floor(Math.random() * 500);
    this.setStatus('backoff', `${(delay / 1000).toFixed(1)} s`);
    this.log(`reconnect in ${(delay / 1000).toFixed(1)} s`);
    clearTimeout(this.reconnectTimer);
    this.reconnectTimer = setTimeout(() => this.open(), delay);
  }

  /** A network became available: if we are waiting in backoff, retry now instead of waiting for the timer. */
  networkAvailable() {
    if (this.userClosed || !this.target) return;
    if (this.status === 'backoff' || this.status === 'closed') {
      clearTimeout(this.reconnectTimer);
      this.attempt = 0;
      this.log('network available: retrying now (backoff reset)');
      this.open();
    }
  }

  /** Called on Wi-Fi/cellular change or app resume: verify quickly instead of waiting for TCP timeouts. */
  async probeNow(reason: string) {
    if (!this.ws || this.status !== 'pc-ready') return;
    try {
      const t0 = Date.now();
      await this.request({t: 'hb'}, 4000);
      this.log(`${reason}: link alive (${Date.now() - t0} ms)`);
    } catch {
      this.dropForReconnect(`${reason}: no heartbeat reply`);
    }
  }

  private startHeartbeat() {
    this.stopHeartbeat();
    this.heartbeatTimer = setInterval(async () => {
      if (this.status !== 'pc-ready') return;
      try {
        await this.request({t: 'hb'}, HEARTBEAT_TIMEOUT_MS);
      } catch {
        if (this.bulkInFlight > 0) {
          this.log(`heartbeat > ${HEARTBEAT_TIMEOUT_MS} ms during bulk transfer (head-of-line) - link kept`);
          return;
        }
        this.dropForReconnect('heartbeat timeout');
      }
    }, HEARTBEAT_MS);
  }

  private stopHeartbeat() {
    clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = undefined;
  }

  private request(msg: {t: string}, timeoutMs: number): Promise<unknown> {
    const seq = ++this.seq;
    return this.await(`${msg.t}:${seq}`, timeoutMs, () => this.ws!.send(JSON.stringify({...msg, seq})));
  }

  private await(key: string, timeoutMs: number, send: () => void): Promise<unknown> {
    return new Promise((resolve, reject) => {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return reject(new Error('not open'));
      const timer = setTimeout(() => {
        this.pending.delete(key);
        reject(new Error(`timeout ${key}`));
      }, timeoutMs);
      this.pending.set(key, {resolve, reject, timer});
      try {
        send();
      } catch (e) {
        clearTimeout(timer);
        this.pending.delete(key);
        reject(e as Error);
      }
    });
  }

  private settle(key: string, data: unknown) {
    const p = this.pending.get(key);
    if (!p) return;
    clearTimeout(p.timer);
    this.pending.delete(key);
    p.resolve(data);
  }

  private failPending(reason: string) {
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new Error(reason));
    }
    this.pending.clear();
  }

  /** 20 pings, then binary echoes (64 KiB, 256 KiB). Same checks as the .NET probe.
   *  Each step is logged as soon as it finishes, so a later failure does not hide earlier results. */
  async runTest(count = 20, sizes = [64 * 1024, 256 * 1024]): Promise<string> {
    if (this.status !== 'pc-ready') throw new Error('PC not ready');
    const rtts: number[] = [];
    for (let i = 0; i < count; i++) {
      const t0 = Date.now();
      await this.request({t: 'ping'}, 5000);
      rtts.push(Date.now() - t0);
    }
    rtts.sort((a, b) => a - b);
    const p95 = rtts[Math.min(count - 1, Math.ceil(count * 0.95) - 1)];
    const ping = `${count} pings: min ${rtts[0]} / median ${rtts[Math.floor(count / 2)]} / p95 ${p95} / max ${rtts[count - 1]} ms`;
    this.log('test: ' + ping);

    for (const bytes of sizes) {
      const payload = new Uint8Array(bytes);
      for (let i = 0; i < payload.length; i++) payload[i] = (i * 31 + 7) & 0xff;
      this.log(`test: sending ${bytes / 1024} KiB...`);
      this.bulkInFlight++;
      const t0 = Date.now();
      let back: ArrayBuffer;
      try {
        back = (await this.await(`binary`, 120_000, () => this.ws!.send(payload.buffer))) as ArrayBuffer;
      } finally {
        this.bulkInFlight--;
      }
      const ms = Date.now() - t0;
      const got = new Uint8Array(back);
      let intact = got.length === payload.length;
      for (let i = 0; intact && i < got.length; i++) if (got[i] !== payload[i]) intact = false;
      // Up and back down through the whole path: 2 x bytes moved in ms.
      const kibps = Math.round((2 * bytes) / 1024 / (ms / 1000));
      const line = `${bytes / 1024} KiB echo ${intact ? 'intact' : 'MISMATCH'} in ${ms} ms (~${kibps} KiB/s round trip)`;
      this.log('test: ' + line);
      if (!intact) throw new Error(line);
    }
    return 'all steps passed';
  }
}

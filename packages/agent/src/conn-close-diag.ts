// Close-time diagnostics for the relay socket: cheap per-socket counters logged
// on conn.ws_close. Numbers and booleans only — never payloads. Diagnostics
// only: none of this feeds liveness or the reconnect schedule.

/** Per-socket counters, read once at close. */
export interface SocketCounters {
  /** WebSocket protocol keepalive pings sent (ws.ping). */
  pings: number;
  /** Protocol pongs received. Counted only — NOT liveness (see app-heartbeat.ts). */
  pongs: number;
  /** App heartbeat pongs received (aic-hb-pong/1). */
  appPongs: number;
  /** Whether a do:ping — the relay's register acknowledgement — arrived. */
  acked: boolean;
  /** Frames received from the relay. */
  rx: number;
}

export function createSocketCounters(): SocketCounters {
  return { pings: 0, pongs: 0, appPongs: 0, acked: false, rx: 0 };
}

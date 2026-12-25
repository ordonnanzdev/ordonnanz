//! Connection traffic measurement and route-flow rules.
//!
//! Rates come only from status counters already polled by the Connection screen. A bounded
//! timeout expires the last nonzero rate when counters stop changing, so route motion never
//! keeps claiming traffic after the core is quiet. Telemetry stays mode-aware: tunnel and
//! direct lanes prefer decision-scoped counters when the core reports them, and proxy-only
//! mode never attributes aggregate bytes to proxied apps unless that telemetry exists.

import type { StatusResponse } from "./bridge/types";

export type ConnectionRouteKind = "tunnel" | "proxy" | "direct" | "unknown";
export type ConnectionPhase = "idle" | "starting" | "active" | "stopping" | "error";

export interface TrafficRatePair {
  up: number;
  down: number;
}

export interface TrafficCounters {
  total: TrafficRatePair;
  proxy: TrafficRatePair | null;
  direct: TrafficRatePair | null;
}

export interface TrafficRates {
  total: TrafficRatePair;
  proxy: TrafficRatePair | null;
  direct: TrafficRatePair | null;
}

export interface TrafficSampler {
  at: number;
  since: number | null;
  generation: number;
  counters: TrafficCounters;
}

export type TrafficBand = "still" | "low" | "medium" | "high";
export type RouteFlowScope = "tunnel" | "proxy" | "direct" | "aggregate" | "unavailable";

export interface RouteFlow {
  scope: RouteFlowScope;
  rates: TrafficRatePair;
  upBand: TrafficBand;
  downBand: TrafficBand;
  moving: boolean;
  telemetryAvailable: boolean;
  label: string;
  description: string;
}

/** A quiet counter window expires well before a delayed status response can look active. */
export const TRAFFIC_RATE_STALE_MS = 2000;

/** Bounded, roughly logarithmic rate bands keep packet motion calm at high throughput. */
export const TRAFFIC_BAND_LOW_MAX = 16 * 1024;
export const TRAFFIC_BAND_MEDIUM_MAX = 256 * 1024;

const zeroPair = (): TrafficRatePair => ({ up: 0, down: 0 });

const copyPair = (pair: TrafficRatePair): TrafficRatePair => ({ up: pair.up, down: pair.down });

const ratePair = (
  previous: TrafficRatePair | null,
  current: TrafficRatePair | null,
  seconds: number,
): TrafficRatePair | null => {
  if (!current) return null;
  if (!previous || seconds <= 0) return zeroPair();
  return {
    up: Math.max(0, Math.round((current.up - previous.up) / seconds)),
    down: Math.max(0, Math.round((current.down - previous.down) / seconds)),
  };
};

const anyCounterDecreased = (previous: TrafficCounters, current: TrafficCounters): boolean => {
  const pairs: Array<[TrafficRatePair | null, TrafficRatePair | null]> = [
    [previous.total, current.total],
    [previous.proxy, current.proxy],
    [previous.direct, current.direct],
  ];
  return pairs.some(([before, after]) =>
    before !== null && after !== null && (after.up < before.up || after.down < before.down));
};

const zeroRates = (counters: TrafficCounters): TrafficRates => ({
  total: zeroPair(),
  proxy: counters.proxy ? zeroPair() : null,
  direct: counters.direct ? zeroPair() : null,
});

/** Read total and decision-scoped session counters without inventing missing fields. */
export const readTrafficCounters = (
  status: Pick<StatusResponse, "bytes_up" | "bytes_down" | "session_bytes_by_decision">,
): TrafficCounters => {
  const decision = status.session_bytes_by_decision;
  return {
    total: { up: status.bytes_up, down: status.bytes_down },
    proxy: decision?.proxy
      ? { up: decision.proxy.up, down: decision.proxy.down }
      : null,
    direct: decision?.direct
      ? { up: decision.direct.up, down: decision.direct.down }
      : null,
  };
};

export const trafficRatesEqual = (a: TrafficRates | null, b: TrafficRates | null): boolean => {
  if (a === b) return true;
  if (!a || !b) return false;
  const pairEqual = (left: TrafficRatePair | null, right: TrafficRatePair | null) =>
    left === right || (left !== null && right !== null && left.up === right.up && left.down === right.down);
  return pairEqual(a.total, b.total) && pairEqual(a.proxy, b.proxy) && pairEqual(a.direct, b.direct);
};

export const trafficRatesMoving = (rates: TrafficRates | null): boolean =>
  Boolean(rates && (
    (rates.proxy && (rates.proxy.up > 0 || rates.proxy.down > 0)) ||
    (rates.direct && (rates.direct.up > 0 || rates.direct.down > 0)) ||
    rates.total.up > 0 ||
    rates.total.down > 0
  ));

export const expireTrafficRates = (rates: TrafficRates): TrafficRates => ({
  total: zeroPair(),
  proxy: rates.proxy ? zeroPair() : null,
  direct: rates.direct ? zeroPair() : null,
});

export const trafficBand = (bytesPerSecond: number): TrafficBand => {
  if (!Number.isFinite(bytesPerSecond) || bytesPerSecond <= 0) return "still";
  if (bytesPerSecond < TRAFFIC_BAND_LOW_MAX) return "low";
  if (bytesPerSecond < TRAFFIC_BAND_MEDIUM_MAX) return "medium";
  return "high";
};

/** A packet is a visual activity unit, not one network packet or TCP connection.
 * Direction-specific measured throughput supplies a density band. When available,
 * the session's aggregate active-connection count only caps density; it cannot
 * create motion on a direction with no traffic or claim per-route attribution.
 */
export const routePacketCount = (bytesPerSecond: number, activeConnections?: number | null): number => {
  const band = trafficBand(bytesPerSecond);
  if (band === "still") return 0;
  const rateCount = band === "low" ? 1 : band === "medium" ? 2 : 3;
  if (activeConnections == null || !Number.isFinite(activeConnections) || activeConnections < 0) return rateCount;
  const connectionCap = activeConnections < 4 ? 1 : activeConnections < 24 ? 2 : 3;
  return Math.min(rateCount, connectionCap);
};

export interface TrafficSampleResult {
  sampler: TrafficSampler;
  rates: TrafficRates;
  reset: boolean;
}

/**
 * Advance a counter sample. Session/generation changes, counter resets, elapsed clamping
 * and missing scopes all fail toward zero instead of producing a fictitious rate.
 */
export const sampleTrafficRates = (
  previous: TrafficSampler | null,
  counters: TrafficCounters,
  meta: { since: number | null; generation: number },
  now: number,
): TrafficSampleResult => {
  const reset =
    !previous ||
    previous.since !== meta.since ||
    previous.generation !== meta.generation ||
    anyCounterDecreased(previous.counters, counters);
  if (reset) {
    return {
      sampler: { at: now, since: meta.since, generation: meta.generation, counters: {
        total: copyPair(counters.total),
        proxy: counters.proxy ? copyPair(counters.proxy) : null,
        direct: counters.direct ? copyPair(counters.direct) : null,
      } },
      rates: zeroRates(counters),
      reset: true,
    };
  }
  const seconds = Math.max(0.05, (now - previous.at) / 1000);
  const rates: TrafficRates = {
    total: ratePair(previous.counters.total, counters.total, seconds) ?? zeroPair(),
    proxy: ratePair(previous.counters.proxy, counters.proxy, seconds),
    direct: ratePair(previous.counters.direct, counters.direct, seconds),
  };
  return {
    sampler: { at: now, since: meta.since, generation: meta.generation, counters: {
      total: copyPair(counters.total),
      proxy: counters.proxy ? copyPair(counters.proxy) : null,
      direct: counters.direct ? copyPair(counters.direct) : null,
    } },
    rates,
    reset: false,
  };
};

/** Resolve which existing counter scope honestly describes the active route flow. */
export const resolveRouteFlow = (
  kind: ConnectionRouteKind,
  phase: ConnectionPhase,
  rates: TrafficRates | null,
  active: boolean,
): RouteFlow => {
  const unavailable = (label: string, description: string): RouteFlow => ({
    scope: "unavailable",
    rates: zeroPair(),
    upBand: "still",
    downBand: "still",
    moving: false,
    telemetryAvailable: false,
    label,
    description,
  });
  if (!active || phase !== "active") {
    return {
      scope: kind === "direct" ? "direct" : kind === "proxy" ? "proxy" : kind === "tunnel" ? "tunnel" : "unavailable",
      rates: zeroPair(),
      upBand: "still",
      downBand: "still",
      moving: false,
      telemetryAvailable: false,
      label: "",
      description: "The route is not active; no traffic is shown.",
    };
  }
  if (!rates) {
    return {
      scope: kind === "direct" ? "direct" : kind === "proxy" ? "proxy" : kind === "tunnel" ? "tunnel" : "unavailable",
      rates: zeroPair(),
      upBand: "still",
      downBand: "still",
      moving: false,
      telemetryAvailable: false,
      label: "Awaiting traffic sample",
      description: "The route is active; waiting for the first traffic sample before showing traffic.",
    };
  }
  let scope: RouteFlowScope;
  let selected: TrafficRatePair;
  let telemetryAvailable = false;
  let label: string;
  let description: string;
  if (kind === "proxy") {
    if (!rates.proxy) {
      return unavailable(
        "Proxy traffic detail unavailable",
        "The core did not report proxy-routed traffic separately. The connected route stays steady rather than attributing aggregate bytes to proxied apps.",
      );
    }
    scope = "proxy";
    selected = rates.proxy;
    telemetryAvailable = true;
    label = "Proxy-routed traffic";
    description = "Only apps that use the local proxy are shown; other apps connect directly.";
  } else if (kind === "direct") {
    if (rates.direct) {
      scope = "direct";
      selected = rates.direct;
      telemetryAvailable = true;
      label = "Direct traffic";
      description = "Optimizer routes every flow directly without a VPN tunnel.";
    } else {
      scope = "aggregate";
      selected = rates.total;
      label = "All traffic direct (aggregate)";
      description = "Optimizer routes every flow directly without a VPN tunnel. The core reported aggregate session bytes, so the route shows those totals.";
    }
  } else if (kind === "tunnel") {
    if (rates.proxy) {
      scope = "tunnel";
      selected = rates.proxy;
      telemetryAvailable = true;
      label = "Tunnel traffic";
      description = "Bytes routed through the tunnel outbound. Direct bypass flows are not included.";
    } else {
      scope = "aggregate";
      selected = rates.total;
      label = "Aggregate session traffic";
      description = "Aggregate session bytes are shown because per-route attribution is unavailable; direct bypass flows may be included.";
    }
  } else {
    return unavailable(
      "Route telemetry unavailable",
      "This mode did not report how traffic is routed, so the route stays steady.",
    );
  }
  const upBand = trafficBand(selected.up);
  const downBand = trafficBand(selected.down);
  return {
    scope,
    rates: copyPair(selected),
    upBand,
    downBand,
    moving: selected.up > 0 || selected.down > 0,
    telemetryAvailable,
    label,
    description,
  };
};

export const routeFlowNote = (flow: RouteFlow, active: boolean): string => {
  if (!active || !flow.label) return "";
  if (flow.scope === "unavailable" || !flow.telemetryAvailable && !flow.moving && flow.label === "Awaiting traffic sample") {
    return flow.label;
  }
  if (!flow.moving) return "Connected · no traffic in the latest sample";
  return flow.label;
};

import { describe, expect, it } from "vitest";
import {
  TRAFFIC_BAND_LOW_MAX,
  TRAFFIC_BAND_MEDIUM_MAX,
  TRAFFIC_RATE_STALE_MS,
  expireTrafficRates,
  readTrafficCounters,
  resolveRouteFlow,
  routeFlowNote,
  routePacketCount,
  sampleTrafficRates,
  trafficBand,
  trafficRatesMoving,
} from "./connectionTraffic";

const status = (up: number, down: number, proxy?: [number, number], direct?: [number, number]) => ({
  bytes_up: up,
  bytes_down: down,
  session_bytes_by_decision: proxy || direct ? {
    proxy: proxy ? { up: proxy[0], down: proxy[1] } : { up: 0, down: 0 },
    direct: direct ? { up: direct[0], down: direct[1] } : { up: 0, down: 0 },
    blocked: { up: 0, down: 0 },
  } : null,
});

describe("connection traffic rate model", () => {
  it("reads total and decision-scoped counters without inventing missing telemetry", () => {
    expect(readTrafficCounters(status(100, 200))).toEqual({
      total: { up: 100, down: 200 },
      proxy: null,
      direct: null,
    });
    expect(readTrafficCounters(status(100, 200, [40, 80], [60, 120]))).toEqual({
      total: { up: 100, down: 200 },
      proxy: { up: 40, down: 80 },
      direct: { up: 60, down: 120 },
    });
  });

  it("starts from a zero baseline and computes rates from counter deltas", () => {
    const first = sampleTrafficRates(null, readTrafficCounters(status(1000, 5000, [600, 3000], [400, 2000])), {
      since: 10, generation: 2,
    }, 1000);
    expect(first.reset).toBe(true);
    expect(first.rates).toEqual({
      total: { up: 0, down: 0 },
      proxy: { up: 0, down: 0 },
      direct: { up: 0, down: 0 },
    });
    const second = sampleTrafficRates(first.sampler, readTrafficCounters(status(1750, 11000, [1350, 7000], [400, 4000])), {
      since: 10, generation: 2,
    }, 2000);
    expect(second.reset).toBe(false);
    expect(second.rates.total).toEqual({ up: 750, down: 6000 });
    expect(second.rates.proxy).toEqual({ up: 750, down: 4000 });
    expect(second.rates.direct).toEqual({ up: 0, down: 2000 });
    expect(trafficRatesMoving(second.rates)).toBe(true);
  });

  it("resets on session, generation and counter resets", () => {
    const baseline = sampleTrafficRates(null, readTrafficCounters(status(1000, 5000)), { since: 10, generation: 2 }, 1000);
    for (const [counters, meta] of [
      [status(100, 5000), { since: 10, generation: 2 }],
      [status(1000, 5000), { since: 11, generation: 2 }],
      [status(1000, 5000), { since: 10, generation: 9 }],
    ] as const) {
      const reset = sampleTrafficRates(baseline.sampler, readTrafficCounters(counters), meta, 2000);
      expect(reset.reset).toBe(true);
      expect(reset.rates.total).toEqual({ up: 0, down: 0 });
    }
  });

  it("treats a scope that appears later as zero until its next delta", () => {
    const first = sampleTrafficRates(null, readTrafficCounters(status(100, 200)), { since: 1, generation: 1 }, 1000);
    const next = sampleTrafficRates(first.sampler, readTrafficCounters(status(200, 400, [50, 100], [150, 300])), {
      since: 1, generation: 1,
    }, 2000);
    expect(next.reset).toBe(false);
    expect(next.rates.proxy).toEqual({ up: 0, down: 0 });
    expect(next.rates.direct).toEqual({ up: 0, down: 0 });
  });

  it("expires nonzero rates to zero without touching other scopes", () => {
    const moving = {
      total: { up: 500, down: 900 },
      proxy: { up: 200, down: 700 },
      direct: null,
    };
    expect(expireTrafficRates(moving)).toEqual({
      total: { up: 0, down: 0 },
      proxy: { up: 0, down: 0 },
      direct: null,
    });
    expect(TRAFFIC_RATE_STALE_MS).toBeLessThanOrEqual(2500);
  });

  it("caps visual packet density by rate and overall connections without inventing motion", () => {
    expect(routePacketCount(0, 1000)).toBe(0);
    expect(routePacketCount(Number.NaN, 1000)).toBe(0);
    expect(routePacketCount(1, 1000)).toBe(1);
    expect(routePacketCount(TRAFFIC_BAND_MEDIUM_MAX, 1)).toBe(1);
    expect(routePacketCount(TRAFFIC_BAND_MEDIUM_MAX, 8)).toBe(2);
    expect(routePacketCount(TRAFFIC_BAND_MEDIUM_MAX, 1000)).toBe(3);
    expect(routePacketCount(TRAFFIC_BAND_LOW_MAX, undefined)).toBe(2);
    expect(routePacketCount(TRAFFIC_BAND_MEDIUM_MAX, undefined)).toBe(3);
    expect(routePacketCount(TRAFFIC_BAND_MEDIUM_MAX, 0)).toBe(1);
  });

  it("maps rates to bounded logarithmic bands", () => {
    expect(trafficBand(0)).toBe("still");
    expect(trafficBand(1)).toBe("low");
    expect(trafficBand(TRAFFIC_BAND_LOW_MAX)).toBe("medium");
    expect(trafficBand(TRAFFIC_BAND_MEDIUM_MAX)).toBe("high");
    expect(trafficBand(Number.NaN)).toBe("still");
  });
});

describe("route flow mode resolution", () => {
  const rates = {
    total: { up: 400, down: 1600 },
    proxy: { up: 300, down: 1500 },
    direct: { up: 100, down: 100 },
  };

  it("prefers decision telemetry for tunnel, proxy and direct routes", () => {
    const tunnel = resolveRouteFlow("tunnel", "active", rates, true);
    expect(tunnel.scope).toBe("tunnel");
    expect(tunnel.rates).toEqual(rates.proxy);
    expect(tunnel.telemetryAvailable).toBe(true);
    expect(tunnel.description).toContain("Direct bypass flows are not included");

    const proxy = resolveRouteFlow("proxy", "active", rates, true);
    expect(proxy.scope).toBe("proxy");
    expect(proxy.rates).toEqual(rates.proxy);
    expect(proxy.description).toContain("other apps connect directly");

    const direct = resolveRouteFlow("direct", "active", rates, true);
    expect(direct.scope).toBe("direct");
    expect(direct.rates).toEqual(rates.direct);
    expect(direct.description).toContain("without a VPN tunnel");
  });

  it("labels aggregate tunnel traffic when decision telemetry is missing", () => {
    const aggregate = resolveRouteFlow("tunnel", "active", {
      total: rates.total, proxy: null, direct: null,
    }, true);
    expect(aggregate.scope).toBe("aggregate");
    expect(aggregate.label).toContain("Aggregate");
    expect(aggregate.telemetryAvailable).toBe(false);
    expect(aggregate.moving).toBe(true);
  });

  it("never attributes aggregate bytes to proxy-only apps when proxy telemetry is missing", () => {
    const proxy = resolveRouteFlow("proxy", "active", {
      total: rates.total, proxy: null, direct: null,
    }, true);
    expect(proxy.scope).toBe("unavailable");
    expect(proxy.moving).toBe(false);
    expect(proxy.rates).toEqual({ up: 0, down: 0 });
    expect(proxy.label).toContain("unavailable");
  });

  it("allows aggregate totals for direct mode because every optimizer flow is direct", () => {
    const direct = resolveRouteFlow("direct", "active", {
      total: rates.total, proxy: null, direct: null,
    }, true);
    expect(direct.scope).toBe("aggregate");
    expect(direct.rates).toEqual(rates.total);
    expect(direct.label).toContain("direct");
  });

  it("leaves unknown modes and inactive phases static", () => {
    const unknown = resolveRouteFlow("unknown", "active", rates, true);
    expect(unknown.scope).toBe("unavailable");
    expect(unknown.moving).toBe(false);

    for (const [kind, phase, active] of [
      ["tunnel", "idle", false],
      ["tunnel", "starting", false],
      ["tunnel", "stopping", false],
      ["tunnel", "error", false],
      ["direct", "active", false],
    ] as const) {
      const flow = resolveRouteFlow(kind, phase, rates, active);
      expect(flow.moving).toBe(false);
      expect(routeFlowNote(flow, active)).toBe("");
    }
  });

  it("shows steady connected copy for an active zero-traffic route", () => {
    const zero = resolveRouteFlow("tunnel", "active", {
      total: { up: 0, down: 0 },
      proxy: { up: 0, down: 0 },
      direct: { up: 0, down: 0 },
    }, true);
    expect(zero.scope).toBe("tunnel");
    expect(zero.moving).toBe(false);
    expect(zero.upBand).toBe("still");
    expect(zero.downBand).toBe("still");
    expect(routeFlowNote(zero, true)).toContain("no traffic");
    expect(routeFlowNote(resolveRouteFlow("proxy", "active", rates, true), true)).toBe("Proxy-routed traffic");
    const waiting = resolveRouteFlow("tunnel", "active", null, true);
    expect(waiting.moving).toBe(false);
    expect(waiting.label).toContain("Awaiting");
    expect(waiting.description).toContain("route is active");
  });
});

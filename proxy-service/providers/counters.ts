import promClient from "@prometheus-io/client";
export const actions = new promClient.Counter({
  name: "actions_total",
  help: "Total number of actions",
  labelNames: ["action"] as const,
});

// Per-vendor upstream calls: _count = requests, _sum/_count = avg latency, buckets = percentiles.
// status is the vendor's HTTP status, or "error" when the call never got a response (timeout, DNS, TLS).
export const upstreamDuration = new promClient.Histogram({
  name: "proxy_upstream_request_duration_seconds",
  help: "Duration of forwarded vendor calls",
  labelNames: ["api", "vendor_environment", "method", "status"] as const,
  buckets: [0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30],
});

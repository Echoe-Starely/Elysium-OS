// Network counters use decimal bits per second. The API keeps fractional Mbps.
const units = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"] as const;
const unitIndex = (bps: number) => {
  let index = 0;
  while (index < units.length - 1 && bps >= 1000 ** (index + 1)) index++;
  return index;
};

export function trafficRate(mbps?: number | null) {
  if (mbps == null || !Number.isFinite(mbps) || mbps < 0) return { value: "—", unit: "" };
  const bps = mbps * 1_000_000;
  if (bps > 0 && bps < 1) return { value: "<1", unit: units[0] };
  let index = unitIndex(bps);
  let amount = bps / 1000 ** index;
  if (amount >= 999.5 && index < units.length - 1) {
    amount /= 1000;
    index++;
  }
  const digits = index === 0 || amount >= 100 ? 0 : 1;
  return { value: amount.toFixed(digits), unit: units[index] };
}

// Three equal grid intervals, sized for both lines. Quantized steps keep the
// axis steady as readings change, with no fixed 10 Mbps floor.
export function trafficScale(peakMbps: number) {
  const peak = Math.max(1, peakMbps * 1_000_000);
  const magnitude = Math.max(1, 10 ** Math.floor(Math.log10(peak / 3)));
  const step = magnitude * ([1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find(n => n * magnitude * 3 >= peak) ?? 10);
  const top = step * 3;
  const index = unitIndex(top);
  const ticks = [3, 2, 1, 0].map(i => String(Number((i * step / 1000 ** index).toFixed(2))));
  return { ceiling: top / 1_000_000, unit: units[index], ticks };
}

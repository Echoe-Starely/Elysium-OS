import type { TrendSample } from "./trendHistory";
import { trafficScale } from "./trafficRate";

type Field = "downloadMbps" | "uploadMbps" | "cpuPercent";
type Row = Pick<TrendSample, "time" | Field>;

// Use the same observations for the paths, scales and inspection cursor.
export function plotWindow(rows: readonly Row[], end: number, span: number) {
  return rows.filter(row => row.time >= end - span && row.time <= end);
}

// Zoom only the visible range. Keep zero anchored and label the absolute
// percentages, so an idle router's small changes remain legible.
function cpuScale(peak: number) {
  const ceiling = [6, 15, 30, 60, 90].find(limit => peak <= limit) ?? 100;
  const ticks = [3, 2, 1, 0].map(i => String(Math.round(i * ceiling / 3)));
  return { ceiling, ticks, unit: "%" };
}

export function plotSeries(rows: readonly Row[], field: Field, end: number, span: number, maxGap: number) {
  const peak = rows.reduce((peak, row) => Math.max(peak, row[field] ?? 0), 0);
  const scale = field === "cpuPercent" ? cpuScale(peak) : trafficScale(peak);

  // The SVG's four grid lines are at 6, 40, 74 and 108 in its 112-unit view box.
  const y = (value: number) => 108 - 102 * value / scale.ceiling;
  const top = (row?: Row) => {
    const value = row?.[field];
    return value == null ? undefined : 100 * y(value) / 112;
  };
  const path: string[] = [];
  let previous: number | undefined;
  let connected = false;
  for (const row of rows) {
    const value = row[field];
    if (value === null) {
      previous = undefined;
      continue;
    }
    const start = previous === undefined || row.time - previous > maxGap;
    const x = 640 * (row.time - (end - span)) / span;
    // With round caps a zero-length segment makes an isolated observation visible.
    path.push((start ? "M" : "L") + x.toFixed(2) + " " + y(value).toFixed(2) + (start ? "h0" : ""));
    previous = row.time;
    if (!start) connected = true;
  }
  return { field, scale, path: path.join(" "), connected, top, latest: top(rows.at(-1)) };
}

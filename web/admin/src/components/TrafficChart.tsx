import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { bytes, date, type Traffic } from "@/api";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

// `bucket` là khung gộp mẫu của GET /stats/traffic theo từng khoảng thời gian.
export const ranges = {
  "1h": { label: "1 giờ", span: HOUR, bucket: 10_000, tick: 10 * MINUTE },
  "24h": {
    label: "24 giờ",
    span: 24 * HOUR,
    bucket: 5 * MINUTE,
    tick: 4 * HOUR,
  },
  "7d": { label: "7 ngày", span: 168 * HOUR, bucket: HOUR, tick: 24 * HOUR },
};

export type Range = keyof typeof ranges;

const series = [
  { key: "tx", name: "Gửi", color: "var(--chart-tx)", opacity: 0.2 },
  { key: "rx", name: "Nhận", color: "var(--chart-rx)", opacity: 0.28 },
];

/** Chèn điểm rỗng vào khoảng không có mẫu để biểu đồ không nối bừa qua đó. */
function withGaps(points: Traffic["points"], bucket: number) {
  return points.flatMap((p, i) => {
    const at = Date.parse(p.at);
    const point = { at, tx: p.txBytes, rx: p.rxBytes };
    const before = i > 0 ? Date.parse(points[i - 1]!.at) : at;
    return at - before > bucket * 2.5
      ? [{ at: before + bucket, tx: null, rx: null }, point]
      : [point];
  });
}

function ticksOf(end: number, { span, tick }: { span: number; tick: number }) {
  const zone = new Date(end).getTimezoneOffset() * MINUTE;
  const first = Math.ceil((end - span - zone) / tick) * tick + zone;
  return Array.from(
    { length: Math.floor((end - first) / tick) + 1 },
    (_, i) => first + i * tick,
  );
}

/** Vạch chia tròn theo đơn vị 1024 để trục ghi 500 MB thay vì 619,9 MB. */
function byteTicks(points: Traffic["points"]) {
  const max = Math.max(1, ...points.flatMap((p) => [p.rxBytes, p.txBytes]));
  const unit = 1024 ** Math.floor(Math.log(max) / Math.log(1024));
  const step =
    unit *
    ([0.25, 0.5, 1, 2, 5, 10, 20, 50, 100, 200, 250].find(
      (n) => n * 4 >= max / unit,
    ) ?? 500);
  return Array.from({ length: Math.ceil(max / step) + 1 }, (_, i) => i * step);
}

export default function TrafficChart({
  points,
  range,
  height = 260,
}: {
  points: Traffic["points"];
  range: Range;
  height?: number;
}) {
  const spec = ranges[range];
  const last = points.at(-1);
  const levels = byteTicks(points);
  const end = Math.max(Date.now(), last ? Date.parse(last.at) : 0);
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart
        data={withGaps(points, spec.bucket)}
        margin={{ top: 8, right: 12, bottom: 0, left: 0 }}
      >
        <CartesianGrid vertical={false} stroke="var(--border)" />
        <XAxis
          dataKey="at"
          type="number"
          domain={[end - spec.span, end]}
          ticks={ticksOf(end, spec)}
          tickFormatter={(at: number) =>
            new Date(at).toLocaleString(
              "vi",
              range === "7d"
                ? { day: "2-digit", month: "2-digit" }
                : { hour: "2-digit", minute: "2-digit" },
            )
          }
          tick={{ fill: "var(--muted-foreground)", fontSize: 12 }}
          tickLine={false}
          axisLine={{ stroke: "var(--border)" }}
          minTickGap={16}
        />
        <YAxis
          tickFormatter={(n: number) => bytes(n)}
          ticks={levels}
          domain={[0, levels.at(-1)!]}
          width={68}
          tick={{ fill: "var(--muted-foreground)", fontSize: 12 }}
          tickLine={false}
          axisLine={false}
        />
        <Tooltip
          labelFormatter={(at) => date(new Date(Number(at)).toISOString())}
          formatter={(value) => bytes(Number(value))}
          contentStyle={{
            borderRadius: 8,
            borderColor: "var(--border)",
            color: "var(--foreground)",
          }}
          itemStyle={{ color: "var(--foreground)" }}
          labelStyle={{ fontWeight: 600 }}
        />
        {series.map(({ key, name, color, opacity }) => (
          <Area
            key={key}
            dataKey={key}
            name={name}
            stroke={color}
            strokeWidth={2}
            fill={color}
            fillOpacity={opacity}
            // Quá ít mẫu thì không vẽ được đường, cần chấm để còn thấy.
            dot={points.length < 3 ? { r: 4, fill: color } : false}
            animationDuration={700}
            animationEasing="ease-out"
          />
        ))}
      </AreaChart>
    </ResponsiveContainer>
  );
}

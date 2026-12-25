import { useRef, useState, type CSSProperties } from "react";
import { ArrowDown, ArrowUp, Shield } from "lucide-react";
import { rate } from "@/api";
import { useSize } from "@/lib/hooks";
import { packetFlow, planTunnels, type Lane } from "@/lib/tunnel";
import { cn } from "@/lib/utils";

const DASH = 9;

export function Packets({
  path,
  value,
  reverse = false,
  delay = 0,
  className,
}: {
  path: string;
  value?: number;
  reverse?: boolean;
  /** Giây; số âm để các đường không chạy đều tăm tắp. */
  delay?: number;
  className: string;
}) {
  const flow = packetFlow(value);
  if (!flow) return null;
  const period = DASH + flow.gap;
  return (
    <path
      d={path}
      fill="none"
      strokeWidth={3}
      strokeLinecap="round"
      strokeDasharray={`${DASH} ${flow.gap}`}
      className={cn("animate-packet motion-reduce:animate-none", className)}
      style={
        {
          "--packet-shift": reverse ? period : -period,
          "--packet-time": period / flow.speed + "s",
          animationDelay: delay + "s",
        } as CSSProperties
      }
    />
  );
}

function Rates({ lane, wide }: { lane: Lane; wide: boolean }) {
  if (lane.txRate === undefined || lane.rxRate === undefined)
    return <span className="text-sidebar-muted">Đang đo</span>;
  if (!wide) return <span>{rate(lane.txRate + lane.rxRate)}</span>;
  return (
    <span className="flex gap-4">
      <span className="flex items-center gap-1">
        <ArrowUp className="size-3.5 text-traffic" aria-hidden="true" />
        <span className="sr-only">Gửi</span>
        {rate(lane.txRate)}
      </span>
      <span className="flex items-center gap-1">
        <ArrowDown className="size-3.5 text-traffic-soft" aria-hidden="true" />
        <span className="sr-only">Nhận</span>
        {rate(lane.rxRate)}
      </span>
    </span>
  );
}

const sum = (lanes: Lane[], key: "txRate" | "rxRate") => {
  const known = lanes.flatMap((lane) => lane[key] ?? []);
  return known.length ? known.reduce((a, b) => a + b, 0) : undefined;
};

export function TunnelMap({ lanes }: { lanes: Lane[] }) {
  const box = useRef<HTMLDivElement>(null);
  const { width } = useSize(box);
  const [hovered, setHovered] = useState<string>();
  // Chưa có phiên thì vẽ vài đường nét đứt làm chỗ chờ.
  const empty = lanes.length === 0;
  const plan = planTunnels(lanes.length || 4, width);
  const narrow = width < 560;
  const rest = lanes.slice(plan.shown);
  const drawn = lanes.slice(0, plan.shown);
  if (rest.length)
    drawn.push({
      ...rest[0]!,
      deviceId: "rest",
      deviceName: "Và " + rest.length + " phiên khác",
      virtualIp: "",
      endpoint: "",
      txRate: sum(rest, "txRate"),
      rxRate: sum(rest, "rxRate"),
    });
  const active = drawn.some(({ deviceId }) => deviceId === hovered)
    ? hovered
    : undefined;

  return (
    <div ref={box} className="relative" style={{ height: plan.height }}>
      <svg
        width={width}
        height={plan.height}
        className="absolute inset-0"
        aria-hidden="true"
      >
        {empty &&
          plan.lanes.map(({ path }) => (
            <path
              key={path}
              d={path}
              fill="none"
              strokeWidth={2}
              strokeLinecap="round"
              strokeDasharray="1 9"
              className="stroke-tunnel"
            />
          ))}
        {drawn.map((lane, i) => {
          const spot = plan.lanes[i];
          if (!spot) return null;
          const busy = !!(lane.txRate || lane.rxRate);
          return (
            <g
              key={lane.deviceId}
              className={cn(
                "transition-opacity duration-150",
                active && active !== lane.deviceId && "opacity-35",
              )}
            >
              <path
                d={spot.path}
                fill="none"
                pathLength={1}
                strokeDasharray={1}
                strokeWidth={plan.wide ? 9 : 4}
                strokeLinecap="round"
                className={cn(
                  "animate-tunnel-open stroke-tunnel motion-reduce:animate-none",
                  busy ? "opacity-55" : "opacity-30",
                )}
              />
              <Packets
                path={spot.path}
                value={lane.rxRate}
                reverse
                className="stroke-traffic-soft"
              />
              <Packets
                path={spot.path}
                value={lane.txRate}
                className="stroke-traffic"
              />
              <circle
                cx={spot.end.x}
                cy={spot.end.y}
                r={plan.wide ? 5 : 3.5}
                className={cn(
                  "stroke-sidebar",
                  busy ? "fill-traffic" : "fill-tunnel",
                )}
                strokeWidth={2}
              />
            </g>
          );
        })}
      </svg>
      <div
        className="absolute grid -translate-x-1/2 -translate-y-1/2 place-items-center rounded-full bg-primary text-white ring-8 ring-primary/30"
        style={{
          left: plan.server.x,
          top: plan.server.y,
          width: narrow ? 40 : 64,
          height: narrow ? 40 : 64,
        }}
      >
        <Shield className={narrow ? "size-5" : "size-7"} aria-hidden="true" />
      </div>
      <p
        className="absolute font-semibold"
        style={
          narrow
            ? { left: 64, top: 18 }
            : {
                left: plan.server.x,
                top: plan.server.y + 46,
                transform: "translateX(-50%)",
              }
        }
      >
        Máy chủ
      </p>
      {empty && (
        <div
          className="absolute inset-y-0 right-0 grid place-items-center"
          style={{ left: narrow ? 48 : 214 }}
        >
          <div className="grid max-w-sm gap-1.5 bg-sidebar px-6 py-4 text-center">
            <p className="text-base font-semibold">Chưa có phiên nào đang mở</p>
            <p className="text-sidebar-muted">
              Khi một thiết bị kết nối, đường hầm của thiết bị đó sẽ hiện ở đây.
            </p>
          </div>
        </div>
      )}
      <ul>
        {drawn.map((lane, i) => {
          const spot = plan.lanes[i];
          if (!spot) return null;
          return (
            <li
              key={lane.deviceId}
              onPointerEnter={() => setHovered(lane.deviceId)}
              onPointerLeave={() => setHovered(undefined)}
              className={cn(
                "absolute flex h-9 animate-in justify-end gap-x-4 pb-0.5 leading-tight duration-300 fade-in",
                plan.wide ? "items-end" : "flex-col",
              )}
              style={{
                left: spot.x,
                top: spot.y - (plan.wide ? 44 : 42),
                width: spot.width,
              }}
            >
              <span
                className="min-w-0 truncate font-semibold"
                title={lane.deviceName}
              >
                {lane.deviceName}
              </span>
              <span
                className={cn(
                  "flex justify-between gap-3 font-mono text-xs whitespace-nowrap tabular-nums",
                  plan.wide && "grow",
                )}
              >
                <span className="text-sidebar-muted">{lane.virtualIp}</span>
                <Rates lane={lane} wide={plan.wide} />
              </span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

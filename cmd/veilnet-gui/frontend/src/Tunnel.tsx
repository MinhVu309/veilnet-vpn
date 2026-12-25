import { useLayoutEffect, useRef, useState, type CSSProperties } from "react";
import type { State } from "./backend";

const DASH = 9;
/** Đường hầm chạy quá mép khung để khuất sau tiêu đề và thẻ thông tin. */
const OVERFLOW = 90;
/** Nửa đường kính nút; ba đường chụm lại trong khoảng này. */
const GATE = 74;

/** Ba đường đi từ máy (dưới) lên server (trên), chụm lại phía sau nút Bật. */
function lanes(width: number, height: number): string[] {
  const middle = width / 2;
  const bottom = height + OVERFLOW;
  const [low, high] = [height / 2 + GATE - 12, height / 2 - GATE + 12];
  const bend = (bottom - low) * 0.55;
  return [-1, 0, 1].map((k) => {
    const far = middle + k * Math.min(width * 0.36, 150);
    // Phía trên chụm hơn để không chạy ngang qua chữ VeilNet ở góc trái.
    const top = middle + k * Math.min(Math.max(middle - 130, 44), 150);
    const near = middle + k * 32;
    return [
      `M ${far} ${bottom}`,
      `C ${far} ${bottom - bend} ${near} ${low + bend} ${near} ${low}`,
      `L ${near} ${high}`,
      `C ${near} ${high - bend} ${top} ${bend - OVERFLOW} ${top} ${-OVERFLOW}`,
    ].join(" ");
  });
}

/** Cùng bậc mật độ và tốc độ gói với bản đồ đường hầm của web admin. */
function packetFlow(rate: number) {
  if (rate <= 0) return undefined;
  if (rate < 1024) return { gap: 150, speed: 45 };
  if (rate < 100 * 1024) return { gap: 90, speed: 70 };
  if (rate < 2 * 1024 * 1024) return { gap: 48, speed: 100 };
  return { gap: 24, speed: 140 };
}

function Packets({
  path,
  flow,
  down = false,
  delay,
}: {
  path: string;
  flow: { gap: number; speed: number } | undefined;
  down?: boolean;
  delay: number;
}) {
  if (!flow) return null;
  const period = DASH + flow.gap;
  return (
    <path
      d={path}
      className={down ? "packets down" : "packets"}
      strokeDasharray={`${DASH} ${flow.gap}`}
      style={
        {
          "--shift": down ? period : -period,
          animationDuration: `${period / flow.speed}s`,
          animationDelay: `${delay}s`,
        } as CSSProperties
      }
    />
  );
}

export function Tunnel({
  state,
  rxRate,
  txRate,
}: {
  state: State;
  rxRate: number;
  txRate: number;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [{ width, height }, setSize] = useState({ width: 0, height: 0 });
  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const measure = () =>
      setSize({ width: el.clientWidth, height: el.clientHeight });
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  const connected = state === "connected";
  // Đang bắt tay thì chỉ có gói đi ra; khi đã kết nối, gói chạy theo tốc độ đo được.
  const up =
    state === "connecting"
      ? { gap: 60, speed: 150 }
      : packetFlow(connected ? txRate : 0);
  const down = packetFlow(connected ? rxRate : 0);
  return (
    <div ref={box} className="tunnel" aria-hidden="true">
      {width > 0 && (
        <svg width={width} height={height}>
          {lanes(width, height).map((path, i) => (
            <g key={i}>
              {connected ? (
                <path d={path} pathLength={1} className="lane open" />
              ) : (
                <path d={path} className="lane closed" />
              )}
              <Packets path={path} flow={up} delay={i * -0.7} />
              <Packets path={path} flow={down} down delay={i * -1.1 - 0.4} />
            </g>
          ))}
        </svg>
      )}
    </div>
  );
}

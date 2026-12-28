import type { Session } from "@/api";

export interface Lane extends Session {
  /** Byte/giây; undefined khi chưa đủ hai mẫu để đo. */
  rxRate?: number;
  txRate?: number;
}

export interface Sample {
  at: number;
  lanes: Lane[];
}

/**
 * Tính tốc độ từ chênh lệch bộ đếm giữa hai lần tải. Bộ đếm cộng dồn theo phiên
 * nên phiên mới (connectedAt khác) hoặc bộ đếm giảm thì coi như chưa đo được.
 */
export function measure(
  previous: Sample | undefined,
  sessions: Session[],
  at: number,
): Sample {
  const before = new Map(previous?.lanes.map((s) => [s.deviceId, s]));
  const seconds = previous ? (at - previous.at) / 1000 : 0;
  // Hai mẫu quá sát nhau cho sai số lớn: giữ mẫu và tốc độ cũ.
  const tooSoon = seconds < 1;
  const lanes = sessions.map((session): Lane => {
    const old = before.get(session.deviceId);
    if (!old || old.connectedAt !== session.connectedAt) return session;
    if (tooSoon)
      return {
        ...session,
        rxBytes: old.rxBytes,
        txBytes: old.txBytes,
        rxRate: old.rxRate,
        txRate: old.txRate,
      };
    const rx = session.rxBytes - old.rxBytes;
    const tx = session.txBytes - old.txBytes;
    if (rx < 0 || tx < 0) return session;
    return { ...session, rxRate: rx / seconds, txRate: tx / seconds };
  });
  return { at: previous && tooSoon ? previous.at : at, lanes };
}

/** Mật độ và tốc độ gói theo bậc, để nhịp chạy không giật mỗi lần làm mới. */
export function packetFlow(rate = 0) {
  if (rate <= 0) return undefined;
  if (rate < 1024) return { gap: 150, speed: 45 };
  if (rate < 100 * 1024) return { gap: 90, speed: 70 };
  if (rate < 2 * 1024 * 1024) return { gap: 48, speed: 100 };
  return { gap: 24, speed: 140 };
}

export interface TunnelPlan {
  height: number;
  server: { x: number; y: number };
  /** Số phiên có đường riêng; phần còn lại gộp vào đường cuối. */
  shown: number;
  wide: boolean;
  lanes: {
    path: string;
    x: number;
    width: number;
    y: number;
    end: { x: number; y: number };
  }[];
}

const LANE_STEP = 6;

export function planTunnels(count: number, width: number): TunnelPlan {
  if (width < 560) {
    const slots = Math.min(count, 10);
    const lanes = Array.from({ length: slots }, (_, i) => {
      const y = 132 + i * 54;
      return {
        path: `M 28 56 V ${y - 14} Q 28 ${y} 42 ${y} H ${width - 8}`,
        x: 48,
        width: width - 56,
        y,
        end: { x: width - 8, y },
      };
    });
    return {
      height: 132 + (slots - 1) * 54 + 20,
      server: { x: 28, y: 28 },
      shown: count > slots ? slots - 1 : slots,
      wide: false,
      lanes,
    };
  }
  const start = Math.min(214, width * 0.25);
  const area = width - start - 12;
  const columns = Math.min(
    Math.max(1, Math.floor(area / 172)),
    Math.ceil(count / 6),
  );
  const slots = Math.min(count, columns * 12);
  const rows = Math.ceil(slots / columns);
  const cell = area / columns;
  const wide = cell >= 420;
  const step = (wide ? 46 : 44) + (columns - 1) * LANE_STEP;
  const height = Math.max(260, rows * step + 40);
  const top = (height - (rows - 1) * step) / 2 + 12;
  const server = { x: 60, y: top + ((rows - 1) * step) / 2 };
  const lanes = Array.from({ length: slots }, (_, i) => {
    const column = Math.floor(i / rows);
    const y = top + (i % rows) * step;
    // Đường của cột sau chạy dưới nhãn của cột trước nên các nhãn không bị cắt.
    const lineY = y + column * LANE_STEP;
    const x = start + column * cell;
    const end = x + cell - 20;
    const bend = (server.x + start) / 2 + 10;
    return {
      path: `M ${server.x} ${server.y} C ${bend} ${server.y} ${bend} ${lineY} ${start - 8} ${lineY} H ${end}`,
      x,
      width: cell - 26,
      y,
      end: { x: end, y: lineY },
    };
  });
  return {
    height,
    server,
    shown: count > slots ? slots - 1 : slots,
    wide,
    lanes,
  };
}

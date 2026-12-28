export interface User {
  id: string;
  fullName: string;
  email: string;
  note: string;
  createdAt: string;
  enabled: boolean;
}

export interface Device {
  userId: string;
  id: string;
  name: string;
  staticIp: string | null;
  publicKey: string;
  enabled: boolean;
  lastSeenAt: string | null;
}

export interface Session {
  deviceId: string;
  deviceName: string;
  endpoint: string;
  virtualIp: string;
  connectedAt: string;
  lastHandshakeAt: string;
  rxBytes: number;
  txBytes: number;
}

export interface Summary {
  totalUsers: number;
  enabledUsers: number;
  totalDevices: number;
  activeSessions: number;
  totalRxBytes: number;
  totalTxBytes: number;
}

export interface Traffic {
  points: { at: string; rxBytes: number; txBytes: number }[];
}

export interface Audit {
  id: number;
  adminId: string;
  action: string;
  targetType: string;
  targetId: string;
  at: string;
}

export interface List<T> {
  items: T[];
  total?: number;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

export async function api<T = void>(
  path: string,
  method = "GET",
  body?: unknown,
): Promise<T> {
  const response = await fetch("/api/v1" + path, {
    method,
    credentials: "include",
    cache: "no-store",
    headers: {
      Accept: "application/json",
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  if (!response.ok) {
    const data = await response.json().catch(() => null);
    if (
      response.status === 401 &&
      path !== "/auth/login" &&
      path !== "/auth/me"
    ) {
      window.dispatchEvent(new Event("veilnet-auth-expired"));
    }
    throw new ApiError(
      response.status,
      data?.error?.message ?? "API chưa sẵn sàng (" + response.status + ").",
    );
  }
  if (response.status === 204) return undefined as T;
  if (!response.headers.get("content-type")?.includes("application/json")) {
    throw new ApiError(502, "Máy chủ chưa cung cấp API quản trị.");
  }
  return response.json() as Promise<T>;
}

export function bytes(n: number, compact = false): string {
  const i = n <= 0 ? 0 : Math.min(4, Math.floor(Math.log(n) / Math.log(1024)));
  const value = n / 1024 ** i;
  const digits = compact && value >= 10 ? 0 : 1;
  return (
    value.toLocaleString("vi", { maximumFractionDigits: digits }) +
    " " +
    ["B", "KB", "MB", "GB", "TB"][i]
  );
}

export const rate = (n: number) => bytes(Math.round(n), true) + "/s";

const actions: Record<string, string> = {
  "user.create": "Tạo người dùng",
  "user.update": "Cập nhật người dùng",
  "user.delete": "Xóa người dùng",
  "device.create": "Tạo thiết bị",
  "device.update": "Cập nhật thiết bị",
  "device.delete": "Xóa thiết bị",
  "session.kick": "Ngắt phiên",
};

export const actionLabel = (action: string) => actions[action] ?? action;

export const date = (s: string) => new Date(s).toLocaleString("vi");

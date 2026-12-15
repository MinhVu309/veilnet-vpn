// Cầu nối tới các hàm Go mà Wails bind vào window.go.main.App.
export type State = "disconnected" | "connecting" | "connected" | "error";

export interface Status {
  state: State;
  message: string;
  configPath: string;
  configName: string;
  virtualIp: string;
  rxRate: number;
  txRate: number;
  rxBytes: number;
  txBytes: number;
  statsSupported: boolean;
  connectedFor: number;
}

interface GoApp {
  ChooseConfig(): Promise<string>;
  Connect(): Promise<void>;
  Disconnect(): Promise<void>;
  Status(): Promise<Status>;
}

declare global {
  interface Window {
    go?: { main?: { App?: GoApp } };
  }
}

// Khi mở bằng `npm run dev` trên trình duyệt (không có Wails) thì dùng bản giả để xem giao diện.
function preview(): GoApp {
  let state: State = "disconnected";
  let since = 0;
  let config = "";
  return {
    async ChooseConfig() {
      config = "/home/vu/Downloads/veilnet.yaml";
      return config;
    },
    async Connect() {
      if (!config) throw new Error("hãy chọn file cấu hình veilnet.yaml trước");
      state = "connecting";
      setTimeout(() => {
        state = "connected";
        since = Date.now();
      }, 1500);
    },
    async Disconnect() {
      state = "disconnected";
    },
    async Status() {
      const on = state === "connected";
      return {
        state,
        message: on ? "Đã kết nối" : state === "connecting" ? "Đang bắt tay..." : "Sẵn sàng kết nối",
        configPath: config,
        configName: config.split("/").pop() ?? "",
        virtualIp: on ? "10.8.0.2" : "",
        rxRate: on ? 128_000 + Math.random() * 20_000 : 0,
        txRate: on ? 74_000 + Math.random() * 10_000 : 0,
        rxBytes: 0,
        txBytes: 0,
        statsSupported: true,
        connectedFor: on ? Math.floor((Date.now() - since) / 1000) : 0,
      };
    },
  };
}

let fallback: GoApp | undefined;

export function backend(): GoApp {
  const real = window.go?.main?.App;
  if (real) return real;
  fallback ??= preview();
  return fallback;
}

export function errorText(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

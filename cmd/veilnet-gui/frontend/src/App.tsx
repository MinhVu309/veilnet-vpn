import { useCallback, useEffect, useState } from "react";
import { backend, errorText, type Status } from "./backend";

const empty: Status = {
  state: "disconnected",
  message: "Sẵn sàng kết nối",
  configPath: "",
  configName: "",
  virtualIp: "",
  rxRate: 0,
  txRate: 0,
  rxBytes: 0,
  txBytes: 0,
  statsSupported: false,
  connectedFor: 0,
};

const badge: Record<Status["state"], string> = {
  disconnected: "Đã ngắt kết nối",
  connecting: "Đang kết nối",
  connected: "Đã kết nối",
  error: "Lỗi kết nối",
};

const action: Record<Status["state"], string> = {
  disconnected: "Bật",
  connecting: "Hủy",
  connected: "Tắt",
  error: "Thử lại",
};

function speed(bytesPerSecond: number, supported: boolean): string {
  if (!supported) return "—";
  if (bytesPerSecond < 1000) return `${Math.round(bytesPerSecond)} B/s`;
  if (bytesPerSecond < 1_000_000) return `${Math.round(bytesPerSecond / 1000)} KB/s`;
  return `${(bytesPerSecond / 1_000_000).toFixed(1)} MB/s`;
}

function duration(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return [h, m, s].map((n) => String(n).padStart(2, "0")).join(":");
}

export default function App() {
  const [status, setStatus] = useState<Status>(empty);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");

  const refresh = useCallback(async () => {
    try {
      setStatus(await backend().Status());
    } catch (err) {
      setNotice(errorText(err));
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 1000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  async function run(task: () => Promise<unknown>) {
    setBusy(true);
    setNotice("");
    try {
      await task();
    } catch (err) {
      setNotice(errorText(err));
    } finally {
      setBusy(false);
      void refresh();
    }
  }

  const { state } = status;
  const toggle = () =>
    run(() =>
      state === "connected" || state === "connecting"
        ? backend().Disconnect()
        : backend().Connect(),
    );
  const caption =
    notice ||
    (state === "connected" ? duration(status.connectedFor) : status.message);

  return (
    <main className={`app ${state}`}>
      <header className="top">
        <span className="brand">VeilNet</span>
        <span className="tag">VPN</span>
      </header>

      <section className="control">
        <span className="badge">
          <i className="dot" aria-hidden="true" />
          {badge[state]}
        </span>
        <button
          type="button"
          className="power"
          onClick={toggle}
          disabled={busy || (!status.configPath && state !== "connected")}
          aria-label={`${action[state]} VeilNet`}
        >
          {action[state]}
        </button>
        <p className={notice || state === "error" ? "caption warn" : "caption"} role="status">
          {caption}
        </p>
      </section>

      <section className="panel info">
        <h2>Thông tin kết nối</h2>
        <dl>
          <div className="full">
            <dt>IP ảo</dt>
            <dd>{status.virtualIp || "—"}</dd>
          </div>
          <div>
            <dt>Tải xuống</dt>
            <dd>{speed(status.rxRate, status.statsSupported || state !== "connected")}</dd>
          </div>
          <div>
            <dt>Tải lên</dt>
            <dd>{speed(status.txRate, status.statsSupported || state !== "connected")}</dd>
          </div>
        </dl>
      </section>

      <section className="panel config">
        <div>
          <span className="label">Cấu hình</span>
          <span className="file" title={status.configPath}>
            {status.configName || "Chưa chọn file"}
          </span>
        </div>
        <button
          type="button"
          className="pick"
          disabled={busy || state === "connected" || state === "connecting"}
          onClick={() => run(() => backend().ChooseConfig())}
        >
          Chọn file
        </button>
      </section>
    </main>
  );
}

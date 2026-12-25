import { useCallback, useEffect, useState } from "react";
import { backend, errorText, type Status } from "./backend";
import { Tunnel } from "./Tunnel";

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
  return `${(bytesPerSecond / 1_000_000).toFixed(1).replace(".", ",")} MB/s`;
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
  const problem = notice || (state === "error" ? status.message : "");
  const measured = status.statsSupported || state !== "connected";

  return (
    <main className={`app ${state}`}>
      <header className="top">
        <svg className="shield" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" />
        </svg>
        <span className="brand">VeilNet</span>
        <span className="tag">VPN</span>
      </header>

      <section className="control">
        <Tunnel state={state} rxRate={status.rxRate} txRate={status.txRate} />
        <button
          type="button"
          className="power"
          onClick={toggle}
          disabled={busy || (!status.configPath && state !== "connected")}
          aria-label={`${action[state]} VeilNet`}
        >
          <span key={state}>{action[state]}</span>
        </button>
      </section>

      <section className="card" aria-label="Thông tin kết nối">
        <div className="state">
          <span className="badge" role="status">
            <i className="dot" aria-hidden="true" />
            {badge[state]}
          </span>
          {!problem && (
            <span className="caption">
              {state === "connected"
                ? duration(status.connectedFor)
                : status.message}
            </span>
          )}
        </div>
        {problem && (
          <p className="problem" role="alert">
            {problem}
          </p>
        )}

        <dl>
          <div className="full">
            <dt>IP ảo</dt>
            <dd className="mono">{status.virtualIp || "—"}</dd>
          </div>
          <div>
            <dt>
              <Arrow className="rx" d="M12 5v14M19 12l-7 7-7-7" />
              Tải xuống
            </dt>
            <dd>{speed(status.rxRate, measured)}</dd>
          </div>
          <div>
            <dt>
              <Arrow className="tx" d="M12 19V5M5 12l7-7 7 7" />
              Tải lên
            </dt>
            <dd>{speed(status.txRate, measured)}</dd>
          </div>
        </dl>

        <div className="config">
          <div>
            <span className="label">Cấu hình</span>
            <span
              className={status.configName ? "file mono" : "file"}
              title={status.configPath}
            >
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
        </div>
      </section>
    </main>
  );
}

function Arrow({ className, d }: { className: string; d: string }) {
  return (
    <svg className={`arrow ${className}`} viewBox="0 0 24 24" aria-hidden="true">
      <path d={d} />
    </svg>
  );
}

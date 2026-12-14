import { useCallback, useEffect, useState, type FormEvent } from "react";
import { QRCodeSVG } from "qrcode.react";
import { Download, Plus, ShieldOff } from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  api,
  bytes,
  date,
  type Audit,
  type Device,
  type List,
  type Session,
  type Summary,
  type Traffic,
  type User,
} from "@/api";
import { Load, Table, useAction, useData } from "@/ui";

export function Overview() {
  const query = useData(useCallback(() => api<Summary>("/stats/summary"), []));
  const s = query.data;
  return (
    <Load {...query}>
      {s && (
        <div className="metrics">
          {[
            ["Người dùng", s.totalUsers],
            ["Thiết bị", s.totalDevices],
            ["Phiên online", s.activeSessions],
            ["Lưu lượng", bytes(s.totalRxBytes + s.totalTxBytes)],
          ].map(([label, value]) => (
            <article className="card" key={label}>
              <span>{label}</span>
              <strong>{value}</strong>
            </article>
          ))}
        </div>
      )}
    </Load>
  );
}

const ownersPageSize = 50;

async function loadOwners() {
  const first = await api<List<User>>("/users?limit=" + ownersPageSize);
  const users = new Map(first.items.map((user) => [user.id, user]));
  for (
    let offset = ownersPageSize;
    offset < (first.total ?? first.items.length);
    offset += ownersPageSize
  ) {
    const page = await api<List<User>>(
      "/users?limit=" + ownersPageSize + "&offset=" + offset,
    );
    for (const user of page.items) users.set(user.id, user);
    if (page.items.length < ownersPageSize) break;
  }
  return [...users.values()];
}

export function Devices() {
  const users = useData(loadOwners);
  const [owner, setOwner] = useState("");
  const [selected, setSelected] = useState<Device>();
  const [editingIp, setEditingIp] = useState<Device>();
  const [secret, setSecret] = useState<{
    deviceId: string;
    yaml: string;
    qr: boolean;
  }>();
  const query = useData(
    useCallback(
      () =>
        owner
          ? api<List<Device>>(
              "/users/" + encodeURIComponent(owner) + "/devices",
            )
          : Promise.resolve({ items: [] }),
      [owner],
    ),
  );
  const action = useAction();
  const devices = owner
    ? (query.data?.items.filter((device) => device.userId === owner) ?? [])
    : [];
  const create = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    void action.run(async () => {
      const staticIp = String(data.get("ip") ?? "").trim();
      const result = await api<{ device: Device; clientConfig?: string }>(
        "/users/" + encodeURIComponent(owner) + "/devices",
        "POST",
        {
          name: String(data.get("name")).trim(),
          publicKey: String(data.get("key")).trim(),
          ...(staticIp ? { staticIp } : {}),
        },
      );
      if (result.clientConfig) {
        setSecret({
          deviceId: result.device.id,
          yaml: result.clientConfig,
          qr: false,
        });
      }
      form.reset();
      query.refresh();
    });
  };
  const download = (yaml: string) => {
    const url = URL.createObjectURL(
      new Blob([yaml], { type: "application/yaml" }),
    );
    Object.assign(document.createElement("a"), {
      href: url,
      download: "veilnet.yaml",
    }).click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  return (
    <>
      <div className="card">
        <label>
          Chủ sở hữu
          <select
            value={owner}
            disabled={action.busy}
            onChange={(e) => {
              setOwner(e.target.value);
              setSelected(undefined);
              setEditingIp(undefined);
              setSecret(undefined);
            }}
          >
            <option value="">Chọn người dùng</option>
            {users.data?.map((u) => (
              <option key={u.id} value={u.id}>
                {u.fullName}
              </option>
            ))}
          </select>
        </label>
        <Load {...users}>{null}</Load>
      </div>
      {owner && (
        <>
          <form className="card fields" onSubmit={create} key={owner}>
            <label>
              Tên thiết bị
              <input name="name" required maxLength={120} />
            </label>
            <label>
              IP tĩnh (tùy chọn)
              <input name="ip" placeholder="10.8.0.10" />
            </label>
            <label>
              Khóa công khai (tùy chọn)
              <input name="key" autoComplete="off" />
            </label>
            <button disabled={action.busy || !!secret}>
              <Plus size={17} />
              Tạo thiết bị
            </button>
          </form>
          {secret && (
            <section className="card" aria-label="Cấu hình một lần">
              <h2>Đã tạo thiết bị</h2>
              <p>Tải cấu hình ngay. Khóa riêng chỉ được trả một lần.</p>
              <div className="actions">
                <button onClick={() => download(secret.yaml)}>
                  <Download size={17} /> Tải veilnet.yaml
                </button>
                <button
                  className="secondary"
                  onClick={() => setSecret({ ...secret, qr: !secret.qr })}
                >
                  {secret.qr ? "Ẩn mã QR" : "Hiện mã QR"}
                </button>
                <button
                  className="secondary"
                  onClick={() => setSecret(undefined)}
                >
                  Đóng
                </button>
              </div>
              {secret.qr && (
                <div className="qr">
                  <QRCodeSVG
                    value={secret.yaml}
                    size={224}
                    marginSize={3}
                    title="Mã QR cấu hình VPN"
                  />
                </div>
              )}
            </section>
          )}
          <Load {...query}>
            <Table
              columns={[
                "Thiết bị",
                "IP tĩnh",
                "Trạng thái",
                "Truy cập gần nhất",
                "Thao tác",
              ]}
              rows={devices.map((d) => ({
                id: d.id,
                cells: [
                  d.name,
                  <div className="actions">
                    {d.staticIp ?? "Động"}
                    <button
                      className="secondary"
                      aria-label={"Sửa IP của " + d.name}
                      disabled={action.busy}
                      onClick={() => setEditingIp(d)}
                    >
                      Sửa IP
                    </button>
                  </div>,
                  d.enabled ? "Cho phép" : "Đã khóa",
                  d.lastSeenAt ? date(d.lastSeenAt) : "—",
                  <button className="secondary" onClick={() => setSelected(d)}>
                    <ShieldOff size={16} />
                    {d.enabled ? "Khóa" : "Mở khóa"}
                  </button>,
                ],
              }))}
            />
          </Load>
          {editingIp && (
            <form
              key={editingIp.id}
              className="card fields"
              onSubmit={(event) => {
                event.preventDefault();
                const ip = String(
                  new FormData(event.currentTarget).get("ip") ?? "",
                ).trim();
                void action.run(async () => {
                  await api(
                    "/devices/" + encodeURIComponent(editingIp.id),
                    "PATCH",
                    { staticIp: ip || null },
                  );
                  setEditingIp(undefined);
                  query.refresh();
                });
              }}
            >
              <h2>Sửa IP của {editingIp.name}</h2>
              <label>
                IP tĩnh (để trống để dùng IP động)
                <input name="ip" defaultValue={editingIp.staticIp ?? ""} />
              </label>
              <div className="actions">
                <button disabled={action.busy}>Lưu IP</button>
                <button
                  type="button"
                  className="secondary"
                  onClick={() => setEditingIp(undefined)}
                >
                  Hủy
                </button>
              </div>
            </form>
          )}
          {selected && (
            <section className="card" aria-label="Xác nhận thiết bị">
              <h2>
                {selected.enabled ? "Khóa" : "Mở khóa"} {selected.name}?
              </h2>
              {selected.enabled && (
                <p>
                  Phiên hiện tại sẽ bị ngắt. Thiết bị phải được mở khóa để kết
                  nối lại.
                </p>
              )}
              <div className="actions">
                <button
                  className="secondary"
                  onClick={() => setSelected(undefined)}
                >
                  Hủy
                </button>
                <button
                  className={selected.enabled ? "danger" : ""}
                  disabled={action.busy}
                  onClick={() =>
                    void action.run(async () => {
                      await api(
                        "/devices/" + encodeURIComponent(selected.id),
                        "PATCH",
                        { enabled: !selected.enabled },
                      );
                      if (
                        selected.enabled &&
                        selected.id === secret?.deviceId
                      ) {
                        setSecret(undefined);
                      }
                      setSelected(undefined);
                      query.refresh();
                    })
                  }
                >
                  Xác nhận
                </button>
              </div>
            </section>
          )}
        </>
      )}
      {action.error && (
        <p role="alert" className="error">
          {action.error}
        </p>
      )}
    </>
  );
}

export function Sessions() {
  const query = useData(useCallback(() => api<List<Session>>("/sessions"), []));
  const { refresh, pending } = query;
  useEffect(() => {
    if (pending) return;
    const timer = window.setTimeout(refresh, 8000);
    return () => window.clearTimeout(timer);
  }, [pending, refresh]);
  const [device, setDevice] = useState<Session>();
  const action = useAction();
  return (
    <>
      <div className="actions">
        <button className="secondary" onClick={query.refresh}>
          Làm mới
        </button>
      </div>
      <Load pending={pending && !query.data} error={query.error}>
        <Table
          columns={[
            "Thiết bị",
            "IP ảo",
            "Endpoint",
            "Kết nối lúc",
            "Gửi / nhận",
            "Thao tác",
          ]}
          rows={(query.data?.items ?? []).map((s) => ({
            id: s.deviceId,
            cells: [
              s.deviceName,
              s.virtualIp,
              s.endpoint,
              date(s.connectedAt),
              bytes(s.txBytes) + " / " + bytes(s.rxBytes),
              <button className="secondary" onClick={() => setDevice(s)}>
                Ngắt phiên
              </button>,
            ],
          }))}
        />
      </Load>
      {device && (
        <section className="card" aria-label="Xác nhận ngắt phiên">
          <h2>Ngắt phiên {device.deviceName}?</h2>
          <p>Thiết bị vẫn có thể kết nối lại.</p>
          <div className="actions">
            <button className="secondary" onClick={() => setDevice(undefined)}>
              Hủy
            </button>
            <button
              className="danger"
              disabled={action.busy}
              onClick={() =>
                void action.run(async () => {
                  await api(
                    "/sessions/" +
                      encodeURIComponent(device.deviceId) +
                      "/kick",
                    "POST",
                  );
                  setDevice(undefined);
                  query.refresh();
                })
              }
            >
              Ngắt phiên
            </button>
          </div>
        </section>
      )}
      {action.error && (
        <p role="alert" className="error">
          {action.error}
        </p>
      )}
    </>
  );
}

export function Statistics() {
  const [range, setRange] = useState("24h");
  const query = useData(
    useCallback(() => api<Traffic>("/stats/traffic?range=" + range), [range]),
  );
  const points = query.data?.points ?? [];
  return (
    <>
      <Overview />
      <section className="card">
        <label>
          Khoảng thời gian
          <select value={range} onChange={(e) => setRange(e.target.value)}>
            <option value="1h">1 giờ</option>
            <option value="24h">24 giờ</option>
            <option value="7d">7 ngày</option>
          </select>
        </label>
        <Load {...query}>
          {points.length === 0 ? (
            <p className="empty">Chưa có mẫu lưu lượng.</p>
          ) : (
            <>
              <ResponsiveContainer width="100%" height={320}>
                <AreaChart data={points} accessibilityLayer>
                  <CartesianGrid vertical={false} />
                  <XAxis
                    dataKey="at"
                    tickFormatter={(v: string) =>
                      new Date(v).toLocaleTimeString("vi", {
                        hour: "2-digit",
                        minute: "2-digit",
                      })
                    }
                  />
                  <YAxis tickFormatter={bytes} width={80} />
                  <Tooltip labelFormatter={(v) => date(String(v))} />
                  <Legend />
                  <Area
                    dataKey="txBytes"
                    name="Gửi"
                    stroke="#0C1B4B"
                    fill="#0C1B4B"
                    fillOpacity={0.12}
                  />
                  <Area
                    dataKey="rxBytes"
                    name="Nhận"
                    stroke="#2477BD"
                    fill="#62A7EA"
                    fillOpacity={0.36}
                  />
                </AreaChart>
              </ResponsiveContainer>
              <details>
                <summary>Xem số liệu dạng bảng</summary>
                <Table
                  columns={["Thời điểm", "Gửi", "Nhận"]}
                  rows={points.map((p, i) => ({
                    id: i,
                    cells: [date(p.at), bytes(p.txBytes), bytes(p.rxBytes)],
                  }))}
                />
              </details>
            </>
          )}
        </Load>
      </section>
    </>
  );
}

export function Logs() {
  const [offset, setOffset] = useState(0);
  const query = useData(
    useCallback(
      () => api<List<Audit>>("/audit?limit=100&offset=" + offset),
      [offset],
    ),
  );
  return (
    <>
      <Load {...query}>
        <Table
          columns={["Thời điểm", "Quản trị viên", "Sự kiện", "Đối tượng"]}
          rows={(query.data?.items ?? []).map((a) => ({
            id: a.id,
            cells: [
              date(a.at),
              a.adminId,
              a.action,
              a.targetType + " · " + a.targetId,
            ],
          }))}
        />
      </Load>
      <div className="actions">
        <button
          className="secondary"
          disabled={offset === 0}
          onClick={() => setOffset(offset - 100)}
        >
          Trang trước
        </button>
        <button
          className="secondary"
          disabled={(query.data?.items.length ?? 0) < 100}
          onClick={() => setOffset(offset + 100)}
        >
          Trang tiếp
        </button>
      </div>
    </>
  );
}

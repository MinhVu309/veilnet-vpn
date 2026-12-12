import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Activity,
  ChartNoAxesCombined,
  ClipboardList,
  LayoutDashboard,
  LogOut,
  Monitor,
  Shield,
  UsersRound,
} from "lucide-react";
import { api, ApiError, type List, type User } from "@/api";
import { Devices, Logs, Overview, Sessions, Statistics } from "@/pages";
import { Load, Table, message, useAction, useData } from "@/ui";

const pages = [
  { id: "overview", label: "Tổng quan", icon: LayoutDashboard, view: Overview },
  { id: "users", label: "Người dùng", icon: UsersRound, view: Users },
  { id: "devices", label: "Thiết bị", icon: Monitor, view: Devices },
  { id: "sessions", label: "Phiên online", icon: Activity, view: Sessions },
  {
    id: "statistics",
    label: "Thống kê",
    icon: ChartNoAxesCombined,
    view: Statistics,
  },
  { id: "logs", label: "Nhật ký", icon: ClipboardList, view: Logs },
];

function currentPage() {
  return pages.find(({ id }) => "#" + id === window.location.hash) ?? pages[0]!;
}

function Users() {
  const query = useData(
    useCallback(() => api<List<User>>("/users?limit=50"), []),
  );
  const [edited, setEdited] = useState<User>();
  const action = useAction();
  const save = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    const note = String(data.get("note") ?? "");
    void action.run(async () => {
      await api(
        edited ? "/users/" + encodeURIComponent(edited.id) : "/users",
        edited ? "PATCH" : "POST",
        {
          fullName: String(data.get("fullName")).trim(),
          email: String(data.get("email")).trim(),
          ...(!edited
            ? { enabled: true, note }
            : note !== (edited.note ?? "")
              ? { note }
              : {}),
        },
      );
      form.reset();
      setEdited(undefined);
      query.refresh();
    });
  };
  return (
    <>
      <form className="card fields" key={edited?.id ?? "new"} onSubmit={save}>
        <label>
          Họ tên
          <input name="fullName" required defaultValue={edited?.fullName} />
        </label>
        <label>
          Email
          <input
            type="email"
            name="email"
            required
            defaultValue={edited?.email}
          />
        </label>
        <label>
          Ghi chú
          <input name="note" defaultValue={edited?.note ?? ""} />
        </label>
        <button disabled={action.busy}>
          {edited ? "Lưu thay đổi" : "Thêm người dùng"}
        </button>
        {edited && (
          <button
            className="secondary"
            type="button"
            onClick={() => setEdited(undefined)}
          >
            Hủy
          </button>
        )}
      </form>
      <Load {...query}>
        <Table
          columns={["Họ tên", "Email", "Trạng thái", "Thao tác"]}
          rows={(query.data?.items ?? []).map((u) => ({
            id: u.id,
            cells: [
              u.fullName,
              u.email,
              u.enabled ? "Hoạt động" : "Đã khóa",
              <div className="actions">
                <button className="secondary" onClick={() => setEdited(u)}>
                  Sửa
                </button>
                <button
                  className="secondary"
                  disabled={action.busy}
                  onClick={() => {
                    if (
                      !u.enabled ||
                      window.confirm(
                        "Khóa người dùng và ngắt các phiên liên quan?",
                      )
                    )
                      void action.run(async () => {
                        await api(
                          "/users/" + encodeURIComponent(u.id),
                          "PATCH",
                          { enabled: !u.enabled },
                        );
                        query.refresh();
                      });
                  }}
                >
                  {u.enabled ? "Khóa" : "Mở khóa"}
                </button>
              </div>,
            ],
          }))}
        />
      </Load>
      {action.error && (
        <p className="error" role="alert">
          {action.error}
        </p>
      )}
    </>
  );
}

export function App() {
  const [page, setPage] = useState(currentPage);
  const [admin, setAdmin] = useState("");
  const [checking, setChecking] = useState(true);
  const action = useAction();

  useEffect(() => {
    let live = true;
    api<{ username: string }>("/auth/me")
      .then(
        (value) => {
          if (live) setAdmin(value.username);
        },
        () => {},
      )
      .finally(() => {
        if (live) setChecking(false);
      });
    const navigate = () => setPage(currentPage());
    const expire = () => setAdmin("");
    window.addEventListener("hashchange", navigate);
    window.addEventListener("veilnet-auth-expired", expire);
    return () => {
      live = false;
      window.removeEventListener("hashchange", navigate);
      window.removeEventListener("veilnet-auth-expired", expire);
    };
  }, []);

  const signIn = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    void action.run(async () => {
      try {
        const { admin: value } = await api<{ admin: { username: string } }>(
          "/auth/login",
          "POST",
          {
            username: String(data.get("username")).trim(),
            password: String(data.get("password")),
          },
        );
        form.reset();
        setAdmin(value.username);
      } catch (err) {
        if (err instanceof ApiError && err.status === 401)
          throw new Error("Tên đăng nhập hoặc mật khẩu không đúng.", {
            cause: err,
          });
        throw new Error(message(err), { cause: err });
      }
    });
  };

  if (!admin)
    return (
      <main className="login">
        <form className="card" onSubmit={signIn}>
          <Shield size={32} aria-hidden="true" />
          <h1>VeilNet Admin</h1>
          {checking ? (
            <p role="status">Đang kiểm tra phiên…</p>
          ) : (
            <>
              <label>
                Tên đăng nhập
                <input name="username" autoComplete="username" required />
              </label>
              <label>
                Mật khẩu
                <input
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  required
                />
              </label>
              <button disabled={action.busy}>Đăng nhập</button>
              {action.error && (
                <p className="error" role="alert">
                  {action.error}
                </p>
              )}
            </>
          )}
        </form>
      </main>
    );

  const View = page.view;
  return (
    <div className="workspace">
      <aside className="sidebar">
        <div className="brand">
          <Shield size={29} aria-hidden="true" /> VeilNet
        </div>
        <nav aria-label="Quản trị">
          {pages.map(({ id, label, icon: Icon }) => (
            <a
              href={"#" + id}
              key={id}
              aria-current={id === page.id ? "page" : undefined}
            >
              <Icon size={18} aria-hidden="true" />
              {label}
            </a>
          ))}
        </nav>
        <button
          className="secondary logout"
          disabled={action.busy}
          onClick={() =>
            void action.run(async () => {
              await api("/auth/logout", "POST");
              setAdmin("");
            })
          }
        >
          <LogOut size={17} aria-hidden="true" />
          Đăng xuất
        </button>
      </aside>
      <main className="content">
        <header className="topbar">
          <h1>{page.label}</h1>
          <span>{admin}</span>
        </header>
        <div className="body">
          {action.error && (
            <p className="error" role="alert">
              {action.error}
            </p>
          )}
          <View key={page.id} />
        </div>
      </main>
    </div>
  );
}

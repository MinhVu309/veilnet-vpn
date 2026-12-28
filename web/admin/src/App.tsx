import { useCallback, useEffect, useState, type CSSProperties } from "react";
import {
  Activity,
  ChartNoAxesCombined,
  CircleUser,
  ClipboardList,
  LayoutDashboard,
  LogOut,
  Monitor,
  PanelLeftClose,
  PanelLeftOpen,
  Shield,
  UsersRound,
} from "lucide-react";
import { api } from "@/api";
import { ErrorText, Notice } from "@/components/Feedback";
import { Button } from "@/components/ui/button";
import { Entering, LEAVE, useAction, withTransition } from "@/lib/hooks";
import { Devices } from "@/pages/Devices";
import { Login } from "@/pages/Login";
import { Logs } from "@/pages/Logs";
import { Overview } from "@/pages/Overview";
import { Sessions } from "@/pages/Sessions";
import { Statistics } from "@/pages/Statistics";
import { Users } from "@/pages/Users";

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

const currentPage = () =>
  Math.max(
    0,
    pages.findIndex(({ id }) => "#" + id === window.location.hash),
  );

const SIDEBAR = "veilnet-sidebar";

function useSidebar() {
  const [open, setOpen] = useState(() => {
    const saved = window.localStorage.getItem(SIDEBAR);
    return saved ? saved === "open" : window.innerWidth >= 1024;
  });
  const toggle = () => {
    window.localStorage.setItem(SIDEBAR, open ? "closed" : "open");
    withTransition(() => setOpen(!open));
  };
  return { open, toggle };
}

/** Thanh bên từ 768px; dưới mức đó thành thanh điều hướng ở cạnh dưới. */
function Navigation({
  index,
  open,
  onToggle,
}: {
  index: number;
  open: boolean;
  onToggle: () => void;
}) {
  const ToggleIcon = open ? PanelLeftClose : PanelLeftOpen;
  return (
    <aside className="bg-sidebar text-sidebar-foreground [view-transition-name:sidebar] max-md:order-last md:row-span-2 md:flex md:flex-col md:gap-6 md:overflow-y-auto md:p-3">
      <p className="flex h-12 items-center justify-center gap-2.5 text-xl font-bold max-md:hidden wide:justify-start wide:px-3">
        <Shield className="size-6 shrink-0" aria-hidden="true" />
        <span className="not-wide:sr-only">VeilNet</span>
      </p>
      <nav
        aria-label="Quản trị"
        className="relative grid grid-cols-6 md:grid-cols-1 md:gap-1"
        style={{ "--i": index } as CSSProperties}
      >
        <span
          aria-hidden="true"
          className="absolute top-0 left-0 h-14 w-1/6 translate-x-[calc(var(--i)*100%)] p-1 transition-[translate] duration-300 ease-out motion-reduce:transition-none md:w-full md:translate-x-0 md:translate-y-[calc(var(--i)*(100%+var(--spacing)))] md:p-0 max-md:px-0.5 wide:h-11"
        >
          <span className="block size-full rounded-md bg-primary" />
        </span>
        {pages.map(({ id, label, icon: Icon }, i) => {
          const [first, ...others] = label.split(" ");
          return (
            <a
              key={id}
              href={"#" + id}
              aria-current={i === index ? "page" : undefined}
              className="relative flex h-14 flex-col items-center justify-center gap-1 rounded-md text-[0.6875rem] font-medium text-sidebar-muted transition-colors duration-150 outline-none hover:text-white focus-visible:ring-2 focus-visible:ring-traffic focus-visible:ring-inset aria-[current=page]:text-white wide:h-11 wide:flex-row wide:justify-start wide:gap-3 wide:px-3 wide:text-sm wide:font-semibold"
            >
              <Icon className="size-5 shrink-0" aria-hidden="true" />
              <span className="whitespace-nowrap">
                {id === "sessions" ? (
                  <>
                    {first}
                    <span className="not-wide:sr-only">
                      {" "}
                      {others.join(" ")}
                    </span>
                  </>
                ) : (
                  label
                )}
              </span>
            </a>
          );
        })}
      </nav>
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        className="mt-auto flex min-h-11 items-center justify-center gap-3 rounded-md text-sm font-medium text-sidebar-muted transition-colors duration-150 outline-none hover:bg-white/5 hover:text-white focus-visible:ring-2 focus-visible:ring-traffic focus-visible:ring-inset max-md:hidden wide:justify-start wide:px-3"
      >
        <ToggleIcon className="size-5 shrink-0" aria-hidden="true" />
        <span className="not-wide:sr-only">
          {open ? "Thu gọn thanh bên" : "Mở thanh bên"}
        </span>
      </button>
    </aside>
  );
}

function Workspace({
  admin,
  onSignedOut,
}: {
  admin: string;
  onSignedOut: () => void;
}) {
  const [index, setIndex] = useState(currentPage);
  const sidebar = useSidebar();
  const action = useAction();
  useEffect(() => {
    const visibility = () =>
      document.documentElement.toggleAttribute(
        "data-tab-hidden",
        document.hidden,
      );
    document.addEventListener("visibilitychange", visibility);
    return () => document.removeEventListener("visibilitychange", visibility);
  }, []);
  useEffect(() => {
    const navigate = () => {
      if (window.dispatchEvent(new Event(LEAVE, { cancelable: true })))
        setIndex(currentPage());
      else window.history.pushState(null, "", "#" + pages[index]!.id);
    };
    window.addEventListener("hashchange", navigate);
    return () => window.removeEventListener("hashchange", navigate);
  }, [index]);
  const page = pages[index]!;
  const View = page.view;
  return (
    <div
      data-sidebar={sidebar.open ? "open" : "closed"}
      className="grid h-dvh grid-cols-[minmax(0,1fr)] grid-rows-[auto_minmax(0,1fr)_auto] md:grid-cols-[auto_minmax(0,1fr)] md:grid-rows-[auto_minmax(0,1fr)] [&>aside]:md:w-24 [&[data-sidebar=open]>aside]:md:w-58"
    >
      <title>{page.label + " · VeilNet Admin"}</title>
      <Navigation index={index} open={sidebar.open} onToggle={sidebar.toggle} />
      <header className="flex items-center gap-3 border-b bg-card px-4 py-2.5 md:px-7">
        <h1
          id="page-title"
          tabIndex={-1}
          className="mr-auto truncate text-xl font-bold outline-none"
        >
          {page.label}
        </h1>
        <p className="flex min-w-0 items-center gap-2 font-medium max-sm:sr-only">
          <CircleUser
            className="size-4 shrink-0 text-muted-foreground"
            aria-hidden="true"
          />
          <span className="truncate">{admin}</span>
        </p>
        <Button
          variant="outline"
          busy={action.busy}
          className="max-sm:w-11 max-sm:px-0"
          onClick={() =>
            void action.run(async () => {
              await api("/auth/logout", "POST");
              onSignedOut();
            })
          }
        >
          <LogOut aria-hidden="true" />
          <span className="max-sm:sr-only">Đăng xuất</span>
        </Button>
      </header>
      <main
        key={page.id}
        className="overflow-y-auto overscroll-contain max-md:[scrollbar-width:none] md:[scrollbar-gutter:stable] md:[scrollbar-width:thin]"
      >
        <div className="mx-auto grid max-w-[90rem] animate-in gap-5 p-4 duration-250 ease-out fade-in motion-safe:slide-in-from-bottom-2 md:py-5 md:pr-4.5 md:pl-7">
          {action.error && <ErrorText>{action.error}</ErrorText>}
          <View />
        </div>
      </main>
      <Notice />
    </div>
  );
}

export function App() {
  const [admin, setAdmin] = useState("");
  const [checking, setChecking] = useState(true);
  // Vừa đăng nhập xong: màn đăng nhập còn nằm trên trong lúc trượt đi.
  const [leaving, setLeaving] = useState(false);
  const removeLogin = useCallback(() => setLeaving(false), []);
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
    const expire = () => {
      setAdmin("");
      setLeaving(false);
    };
    window.addEventListener("veilnet-auth-expired", expire);
    return () => {
      live = false;
      window.removeEventListener("veilnet-auth-expired", expire);
    };
  }, []);

  if (checking)
    return (
      <main className="grid min-h-dvh animate-in place-items-center delay-300 duration-200 fill-mode-both fade-in">
        <p role="status" className="flex items-center gap-2.5 font-medium">
          <Shield className="size-5 text-primary" aria-hidden="true" />
          Đang kiểm tra phiên…
        </p>
      </main>
    );
  return (
    <Entering value={leaving}>
      {admin && (
        <Workspace
          admin={admin}
          onSignedOut={() => withTransition(() => setAdmin(""))}
        />
      )}
      {(!admin || leaving) && (
        <Login
          leaving={leaving}
          onSignedIn={(name) => {
            setAdmin(name);
            setLeaving(true);
          }}
          onLeft={removeLogin}
        />
      )}
    </Entering>
  );
}

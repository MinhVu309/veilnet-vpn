import { useCallback, useRef } from "react";
import {
  actionLabel,
  api,
  date,
  type Audit,
  type List,
  type Session,
} from "@/api";
import { Empty, Load } from "@/components/Feedback";
import { PageIntro } from "@/components/Page";
import { Summary } from "@/components/Summary";
import { TrafficPanel } from "@/components/TrafficPanel";
import { TunnelMap } from "@/components/TunnelMap";
import { Skeleton } from "@/components/ui/skeleton";
import { useData } from "@/lib/hooks";
import { measure, type Sample } from "@/lib/tunnel";

function Tunnels() {
  const sample = useRef<Sample>(undefined);
  const query = useData(
    useCallback(async () => {
      const { items } = await api<List<Session>>("/sessions");
      sample.current = measure(sample.current, items, performance.now());
      return sample.current.lanes;
    }, []),
    8000,
    // Mẫu thứ hai lấy sớm để có tốc độ ngay, sau đó giữ nhịp 8 giây.
    2000,
  );
  return (
    <section className="grid gap-4 rounded-xl bg-sidebar p-5 text-sidebar-foreground max-md:p-4">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div>
          <h2 className="text-base font-bold">Bản đồ đường hầm</h2>
          <p className="max-w-[80ch] text-sidebar-muted">
            Mỗi đường là một phiên đang mở. Lưu lượng càng cao, gói tin chạy
            càng dày và nhanh.
          </p>
        </div>
        <ul className="flex flex-wrap gap-x-5 gap-y-1">
          <li className="flex items-center gap-2">
            <span
              className="h-1 w-4 rounded-full bg-traffic"
              aria-hidden="true"
            />
            Gửi tới thiết bị
          </li>
          <li className="flex items-center gap-2">
            <span
              className="h-1 w-4 rounded-full bg-traffic-soft"
              aria-hidden="true"
            />
            Nhận từ thiết bị
          </li>
        </ul>
      </div>
      <Load {...query} skeleton={<Skeleton className="h-60 bg-white/5" />}>
        <TunnelMap lanes={query.data ?? []} />
      </Load>
    </section>
  );
}

function RecentLogs() {
  const query = useData(
    useCallback(() => api<List<Audit>>("/audit?limit=6"), []),
    30_000,
  );
  const items = query.data?.items ?? [];
  return (
    <section className="grid min-w-0 content-start gap-3 rounded-lg border bg-card p-5">
      <div className="flex items-center justify-between gap-3">
        <h2 className="text-base font-bold">Nhật ký gần nhất</h2>
        <a
          href="#logs"
          className="-my-2 inline-flex min-h-11 items-center rounded-md px-1 font-semibold text-primary outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring"
        >
          Xem nhật ký
        </a>
      </div>
      <Load {...query}>
        {items.length === 0 ? (
          <Empty>Chưa có thao tác quản trị nào được ghi.</Empty>
        ) : (
          <ul className="divide-y">
            {items.map((a) => (
              <li
                key={a.id}
                className="grid animate-in gap-0.5 py-2.5 duration-300 fade-in first:pt-0 last:pb-0"
              >
                <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                  <span className="font-semibold">{actionLabel(a.action)}</span>
                  <time
                    dateTime={a.at}
                    className="text-xs text-muted-foreground tabular-nums"
                  >
                    {date(a.at)}
                  </time>
                </div>
                <span className="truncate font-mono text-xs text-muted-foreground">
                  {a.targetId}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Load>
    </section>
  );
}

export function Overview() {
  return (
    <>
      <PageIntro>
        Theo dõi thiết bị, phiên kết nối và lưu lượng của VeilNet.
      </PageIntro>
      <Summary />
      <Tunnels />
      <div className="grid gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <TrafficPanel range="24h" height={300} />
        <RecentLogs />
      </div>
    </>
  );
}

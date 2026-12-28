import { useCallback, type ReactNode } from "react";
import { api, bytes, type Summary as SummaryData } from "@/api";
import { Count, Load } from "@/components/Feedback";
import { Skeleton } from "@/components/ui/skeleton";
import { useData } from "@/lib/hooks";

function Figure({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid content-start gap-0.5 bg-card px-5 py-4 max-lg:px-4 max-md:py-3">
      <dt className="whitespace-nowrap text-muted-foreground">{label}</dt>
      <dd className="text-xl font-bold tabular-nums">{children}</dd>
    </div>
  );
}

/** Dải số liệu của GET /stats/summary, dùng ở Tổng quan và Thống kê. */
export function Summary() {
  const query = useData(
    useCallback(() => api<SummaryData>("/stats/summary"), []),
    8000,
  );
  const s = query.data;
  return (
    <Load {...query} skeleton={<Skeleton className="h-21" />}>
      {s && (
        <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-border max-md:[&>:first-child]:col-span-2 md:grid-cols-[1.2fr_1fr_1.7fr_1.1fr_1.1fr]">
          <Figure label="Phiên online">
            <Count value={s.activeSessions} />
          </Figure>
          <Figure label="Thiết bị">
            <Count value={s.totalDevices} />
          </Figure>
          <Figure label="Người dùng">
            <Count value={s.totalUsers} />
            <span className="ml-2 text-sm whitespace-nowrap font-normal text-muted-foreground">
              {s.enabledUsers.toLocaleString("vi")} hoạt động
            </span>
          </Figure>
          <Figure label="Tổng gửi">
            <Count
              value={s.totalTxBytes}
              from={s.totalTxBytes}
              format={(n) => bytes(n)}
            />
          </Figure>
          <Figure label="Tổng nhận">
            <Count
              value={s.totalRxBytes}
              from={s.totalRxBytes}
              format={(n) => bytes(n)}
            />
          </Figure>
        </dl>
      )}
    </Load>
  );
}

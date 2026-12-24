import { lazy, Suspense, use, useCallback, type ReactNode } from "react";
import { api, bytes, date, type Traffic } from "@/api";
import { DataTable } from "@/components/DataTable";
import { Empty, Load } from "@/components/Feedback";
import type { Range } from "@/components/TrafficChart";
import { Skeleton } from "@/components/ui/skeleton";
import { Entering, useData } from "@/lib/hooks";

// Recharts nặng hơn phần còn lại của trang nên tách riêng, đăng nhập mở nhanh hơn.
const TrafficChart = lazy(() => import("@/components/TrafficChart"));

export function TrafficPanel({
  range,
  height = 260,
  table = false,
  control,
}: {
  range: Range;
  height?: number;
  table?: boolean;
  control?: ReactNode;
}) {
  const query = useData(
    useCallback(() => api<Traffic>("/stats/traffic?range=" + range), [range]),
    60_000,
  );
  const entering = use(Entering);
  const points = query.data?.points ?? [];
  const skeleton = <Skeleton style={{ height }} />;
  return (
    <section className="grid min-w-0 content-start gap-4 rounded-lg border bg-card p-5">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div>
          <h2 className="text-base font-bold">Lưu lượng của các phiên</h2>
          <p className="max-w-[80ch] text-muted-foreground">
            Tổng cộng dồn của các phiên đang mở tại mỗi thời điểm, về 0 khi
            phiên kết thúc.
          </p>
        </div>
        {control}
      </div>
      <Legend />
      <Load {...query} skeleton={skeleton}>
        {points.length === 0 ? (
          <Empty>
            Chưa có mẫu lưu lượng trong khoảng này. Máy chủ ghi mẫu 10 giây một
            lần khi có phiên đang mở.
          </Empty>
        ) : (
          <>
            {entering ? (
              skeleton
            ) : (
              <Suspense fallback={skeleton}>
                <TrafficChart points={points} range={range} height={height} />
              </Suspense>
            )}
            {table && (
              <details className="group">
                <summary className="flex min-h-11 w-fit cursor-pointer items-center rounded-md font-semibold text-primary outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring">
                  Xem số liệu dạng bảng
                </summary>
                <div className="mt-2 max-h-96 overflow-y-auto">
                  <DataTable
                    columns={[
                      { label: "Thời điểm" },
                      { label: "Gửi", end: true },
                      { label: "Nhận", end: true },
                    ]}
                    rows={points.map((p) => ({
                      id: p.at,
                      cells: [
                        date(p.at),
                        <span className="font-mono tabular-nums">
                          {bytes(p.txBytes)}
                        </span>,
                        <span className="font-mono tabular-nums">
                          {bytes(p.rxBytes)}
                        </span>,
                      ],
                    }))}
                  />
                </div>
              </details>
            )}
          </>
        )}
      </Load>
    </section>
  );
}

function Legend() {
  return (
    <ul className="flex gap-5">
      <li className="flex items-center gap-2">
        <span
          className="size-3 rounded-sm bg-(--chart-tx)"
          aria-hidden="true"
        />
        Gửi
      </li>
      <li className="flex items-center gap-2">
        <span
          className="size-3 rounded-sm bg-(--chart-rx)"
          aria-hidden="true"
        />
        Nhận
      </li>
    </ul>
  );
}

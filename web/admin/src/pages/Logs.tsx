import { useCallback, useState } from "react";
import { actionLabel, api, date, type Audit, type List } from "@/api";
import { DataTable, Pager, TableSkeleton } from "@/components/DataTable";
import { Empty, Load } from "@/components/Feedback";
import { PageIntro } from "@/components/Page";
import { useData } from "@/lib/hooks";

const LIMIT = 100;

export function Logs() {
  const [offset, setOffset] = useState(0);
  const query = useData(
    useCallback(
      () => api<List<Audit>>("/audit?limit=" + LIMIT + "&offset=" + offset),
      [offset],
    ),
  );
  const items = query.data?.items ?? [];
  return (
    <>
      <PageIntro>Tra cứu thao tác quản trị, mới nhất ở trên.</PageIntro>
      <Load {...query} skeleton={<TableSkeleton rows={8} />}>
        {items.length === 0 ? (
          <Empty>Chưa có thao tác quản trị nào được ghi.</Empty>
        ) : (
          <DataTable
            columns={[
              { label: "Thời điểm" },
              { label: "Sự kiện" },
              { label: "Đối tượng" },
              { label: "Quản trị viên" },
            ]}
            rows={items.map((a) => ({
              id: a.id,
              cells: [
                <span className="tabular-nums">{date(a.at)}</span>,
                <>
                  <span className="font-semibold">{actionLabel(a.action)}</span>
                  <span className="block font-mono text-xs text-muted-foreground">
                    {a.action}
                  </span>
                </>,
                <span className="font-mono text-xs">
                  {a.targetType} · {a.targetId}
                </span>,
                <span className="font-mono text-xs">{a.adminId}</span>,
              ],
            }))}
          />
        )}
        <Pager
          offset={offset}
          limit={LIMIT}
          count={items.length}
          total={query.data?.total}
          onChange={setOffset}
        />
      </Load>
    </>
  );
}

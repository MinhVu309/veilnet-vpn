import { useState, type ReactNode } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { cn } from "@/lib/utils";

export interface Column {
  label: string;
  /** Căn phải: số liệu và cột thao tác. */
  end?: boolean;
}

export function DataTable({
  columns,
  rows,
}: {
  columns: Column[];
  rows: { id: string | number; cells: ReactNode[] }[];
}) {
  // Hàng không có trong lần hiện đầu là hàng mới, được tô sáng một lần.
  const [initial] = useState(() => new Set(rows.map(({ id }) => id)));
  return (
    <div className="animate-in overflow-hidden rounded-lg border bg-card duration-200 fade-in">
      <Table>
        <TableHeader>
          <TableRow>
            {columns.map(({ label, end }) => (
              <TableHead
                key={label}
                className={cn(
                  end && "text-right",
                  label === "Thao tác" && "md:sticky md:right-0 md:bg-muted",
                )}
              >
                {label}
              </TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map(({ id, cells }) => (
            <TableRow
              key={id}
              className={cn(!initial.has(id) && "animate-row-new")}
            >
              {cells.map((cell, i) => (
                <TableCell
                  key={columns[i]!.label}
                  className={cn(
                    columns[i]!.end && "md:text-right",
                    // Cột thao tác luôn trong tầm tay khi bảng phải cuộn ngang.
                    columns[i]!.label === "Thao tác" &&
                      "md:sticky md:right-0 md:bg-card",
                  )}
                >
                  <span
                    className={cn(
                      "shrink-0 text-xs text-muted-foreground md:hidden",
                      i === 0 && "hidden",
                    )}
                    aria-hidden="true"
                  >
                    {columns[i]!.label}
                  </span>
                  <div
                    className={cn(
                      "min-w-0 max-md:wrap-anywhere",
                      i > 0 && "max-md:text-right",
                    )}
                  >
                    {cell}
                  </div>
                </TableCell>
              ))}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

export function TableSkeleton({ rows = 6 }: { rows?: number }) {
  return (
    <div className="overflow-hidden rounded-lg border bg-card">
      <div className="h-10 bg-muted" />
      {Array.from({ length: rows }, (_, i) => (
        <div
          key={i}
          className="flex h-15 items-center gap-8 border-b px-4 last:border-0"
        >
          <Skeleton className="h-4 w-40" />
          <Skeleton className="h-4 flex-1" />
          <Skeleton className="h-4 w-24 max-md:hidden" />
        </div>
      ))}
    </div>
  );
}

export function Pager({
  offset,
  limit,
  count,
  total,
  onChange,
}: {
  offset: number;
  limit: number;
  /** Số mục của trang đang xem. */
  count: number;
  total?: number;
  onChange: (offset: number) => void;
}) {
  const more = total === undefined ? count >= limit : offset + count < total;
  if (offset === 0 && !more) return null;
  return (
    <nav
      aria-label="Phân trang"
      className="flex flex-wrap items-center justify-end gap-2"
    >
      {count > 0 && (
        <p className="mr-auto text-muted-foreground tabular-nums">
          {offset + 1}–{offset + count}
          {total !== undefined && " trong " + total.toLocaleString("vi")}
        </p>
      )}
      <Button
        variant="outline"
        disabled={offset === 0}
        onClick={() => onChange(Math.max(0, offset - limit))}
      >
        <ChevronLeft aria-hidden="true" />
        Trang trước
      </Button>
      <Button
        variant="outline"
        disabled={!more}
        onClick={() => onChange(offset + limit)}
      >
        Trang tiếp
        <ChevronRight aria-hidden="true" />
      </Button>
    </nav>
  );
}

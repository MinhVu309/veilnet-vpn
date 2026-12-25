import { useEffect, useRef, useState, type ReactNode } from "react";
import { CircleAlert, CircleCheck, Lock, RotateCw } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { reducedMotion, useNotice } from "@/lib/hooks";
import { cn } from "@/lib/utils";

export function ErrorText({ children }: { children: ReactNode }) {
  return (
    <p
      role="alert"
      className="flex animate-in items-start gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2.5 text-sm font-medium text-destructive duration-200 fade-in"
    >
      <CircleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <span className="min-w-0 wrap-anywhere first-letter:uppercase">
        {children}
      </span>
    </p>
  );
}

export function Load({
  pending,
  error,
  refresh,
  skeleton = <Skeleton className="h-60" />,
  children,
}: {
  pending: boolean;
  error: string;
  refresh?: () => void;
  skeleton?: ReactNode;
  children: ReactNode;
}) {
  if (pending)
    return (
      <div
        role="status"
        className="animate-in delay-150 duration-200 fill-mode-both fade-in"
      >
        <span className="sr-only">Đang tải…</span>
        <div aria-hidden="true">{skeleton}</div>
      </div>
    );
  if (error)
    return (
      <div className="grid justify-items-start gap-3 rounded-lg border bg-card p-4 text-foreground">
        <ErrorText>{error}</ErrorText>
        {refresh && (
          <Button variant="outline" onClick={refresh}>
            <RotateCw aria-hidden="true" />
            Thử lại
          </Button>
        )}
      </div>
    );
  return <>{children}</>;
}

export function Empty({
  children,
  action,
}: {
  children: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="grid justify-items-center gap-4 rounded-lg border border-dashed border-input/60 px-6 py-12 text-center text-muted-foreground">
      <p className="max-w-[48ch]">{children}</p>
      {action}
    </div>
  );
}

export function StatusBadge({ on, label }: { on: boolean; label: string }) {
  return (
    <Badge variant={on ? "default" : "destructive"}>
      {on ? <CircleCheck aria-hidden="true" /> : <Lock aria-hidden="true" />}
      {label}
    </Badge>
  );
}

/** Chấm báo có kết nối đang mở; vòng sáng lan ra lặp lại khi `on`. */
export function LiveDot({ on }: { on: boolean }) {
  return (
    <span className="relative flex size-2.5 shrink-0" aria-hidden="true">
      {on && (
        <span className="absolute inset-0 animate-ping rounded-full bg-primary/60 motion-reduce:hidden" />
      )}
      <span
        className={cn(
          "relative size-2.5 rounded-full",
          on ? "bg-primary" : "bg-input",
        )}
      />
    </span>
  );
}

/** Số đếm chạy từ giá trị đang hiện tới giá trị mới. */
export function Count({
  value,
  from = 0,
  format = (n) => Math.round(n).toLocaleString("vi"),
}: {
  value: number;
  from?: number;
  format?: (n: number) => string;
}) {
  const [shown, setShown] = useState(from);
  const current = useRef(from);
  useEffect(() => {
    const begin = current.current;
    const started = performance.now();
    const duration = reducedMotion() || document.hidden ? 0 : 350;
    let frame = requestAnimationFrame(function tick(now) {
      const t = duration ? Math.min(1, (now - started) / duration) : 1;
      current.current = begin + (value - begin) * (1 - (1 - t) ** 3);
      setShown(current.current);
      if (t < 1) frame = requestAnimationFrame(tick);
    });
    return () => cancelAnimationFrame(frame);
  }, [value]);
  return <span className="tabular-nums">{format(shown)}</span>;
}

/** Vùng aria-live luôn có mặt để trình đọc màn hình bắt được thông báo mới. */
export function Notice() {
  const notice = useNotice();
  return (
    <div
      role="status"
      aria-live="polite"
      className="pointer-events-none fixed inset-x-4 bottom-20 z-40 flex justify-center md:inset-x-auto md:right-6 md:bottom-6"
    >
      {notice && (
        <p
          key={notice.id}
          className="flex animate-in items-center gap-2.5 rounded-lg bg-foreground px-4 py-3 text-sm font-medium text-white shadow-lg duration-250 ease-out fade-in motion-safe:slide-in-from-bottom-3"
        >
          <CircleCheck className="size-4 text-traffic" aria-hidden="true" />
          <span className="min-w-0 wrap-anywhere">{notice.text}</span>
        </p>
      )}
    </div>
  );
}

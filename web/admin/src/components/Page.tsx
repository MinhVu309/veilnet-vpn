import type { ReactNode } from "react";

/** Phần đầu nội dung của trang: mô tả ngắn và thao tác chính. */
export function PageIntro({
  children,
  action,
}: {
  children: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="text-muted-foreground">{children}</div>
      {action}
    </div>
  );
}

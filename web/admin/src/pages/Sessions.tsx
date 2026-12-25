import { useCallback, useState } from "react";
import { RotateCw } from "lucide-react";
import { api, bytes, date, type List, type Session } from "@/api";
import { DataTable, TableSkeleton } from "@/components/DataTable";
import { Empty, LiveDot, Load } from "@/components/Feedback";
import { ConfirmDialog, focusTitle } from "@/components/Modals";
import { PageIntro } from "@/components/Page";
import { Button } from "@/components/ui/button";
import { notify, useData } from "@/lib/hooks";
import { cn } from "@/lib/utils";

export function Sessions() {
  const query = useData(
    useCallback(() => api<List<Session>>("/sessions"), []),
    8000,
  );
  const [device, setDevice] = useState<Session>();
  const sessions = query.data?.items ?? [];

  const kick = async ({ deviceId, deviceName }: Session) => {
    await api("/sessions/" + encodeURIComponent(deviceId) + "/kick", "POST");
    query.refresh();
    return () => {
      // Hàng vừa ngắt sắp biến mất nên đưa tiêu điểm về tiêu đề trang.
      focusTitle();
      notify("Đã ngắt phiên " + deviceName + ".");
    };
  };

  return (
    <>
      <PageIntro
        action={
          <Button variant="outline" onClick={query.refresh}>
            <RotateCw
              className={cn(
                query.refreshing && "animate-spin motion-reduce:animate-none",
              )}
              aria-hidden="true"
            />
            Làm mới
          </Button>
        }
      >
        {query.data ? (
          <span className="flex items-center gap-2.5">
            <LiveDot on={sessions.length > 0} />
            <span>
              <strong className="text-foreground tabular-nums">
                {sessions.length}
              </strong>{" "}
              phiên đang mở, tự làm mới mỗi 8 giây.
            </span>
          </span>
        ) : (
          "Xem các kết nối đang mở và ngắt phiên khi cần."
        )}
      </PageIntro>
      <Load {...query} skeleton={<TableSkeleton />}>
        {sessions.length === 0 ? (
          <Empty>
            Chưa có phiên nào đang mở. Phiên xuất hiện ở đây khi một thiết bị
            kết nối VPN.
          </Empty>
        ) : (
          <DataTable
            columns={[
              { label: "Thiết bị" },
              { label: "IP ảo" },
              { label: "Endpoint" },
              { label: "Kết nối lúc" },
              { label: "Bắt tay gần nhất" },
              { label: "Gửi / nhận", end: true },
              { label: "Thao tác", end: true },
            ]}
            rows={sessions.map((s) => ({
              id: s.deviceId,
              cells: [
                <span className="font-semibold">{s.deviceName}</span>,
                <span className="font-mono tabular-nums">{s.virtualIp}</span>,
                <span className="font-mono tabular-nums">{s.endpoint}</span>,
                <span className="tabular-nums">{date(s.connectedAt)}</span>,
                <span className="tabular-nums">
                  {s.lastHandshakeAt ? date(s.lastHandshakeAt) : "—"}
                </span>,
                <span className="font-mono tabular-nums">
                  {bytes(s.txBytes)} / {bytes(s.rxBytes)}
                </span>,
                <Button
                  variant="outline"
                  className="text-destructive hover:border-destructive/40 hover:bg-destructive/5 hover:text-destructive"
                  aria-label={"Ngắt phiên " + s.deviceName}
                  onClick={() => setDevice(s)}
                >
                  Ngắt phiên
                </Button>,
              ],
            }))}
          />
        )}
      </Load>
      {device && (
        <ConfirmDialog
          title={"Ngắt phiên " + device.deviceName + "?"}
          description={
            "Thiết bị " +
            device.virtualIp +
            " sẽ mất kết nối VPN ngay. Thiết bị vẫn có thể kết nối lại."
          }
          confirmLabel="Ngắt phiên"
          danger
          onConfirm={() => kick(device)}
          onClosed={() => setDevice(undefined)}
        />
      )}
    </>
  );
}

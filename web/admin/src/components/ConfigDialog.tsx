import { useState } from "react";
import { QRCodeSVG } from "qrcode.react";
import { Download, QrCode } from "lucide-react";
import type { Device } from "@/api";
import { ErrorText } from "@/components/Feedback";
import { useModal } from "@/components/Modals";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

function download(yaml: string) {
  const url = URL.createObjectURL(
    new Blob([yaml], { type: "application/yaml" }),
  );
  Object.assign(document.createElement("a"), {
    href: url,
    download: "veilnet.yaml",
  }).click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Cấu hình chỉ trả một lần: chưa tải thì phải xác nhận mới đóng được. */
export function ConfigDialog({
  device,
  yaml,
  onClosed,
}: {
  device: Device;
  yaml: string;
  onClosed: () => void;
}) {
  const [qr, setQr] = useState(false);
  const [saved, setSaved] = useState(false);
  const [asking, setAsking] = useState(false);
  const modal = useModal({
    onClosed,
    locked: !saved,
    onBlocked: () => setAsking(true),
  });
  return (
    <Dialog {...modal.root}>
      <DialogContent
        {...modal.content}
        onInteractOutside={(event) => event.preventDefault()}
      >
        <DialogHeader>
          <DialogTitle>Đã tạo thiết bị</DialogTitle>
          <DialogDescription>
            Tải cấu hình ngay. Khóa riêng chỉ được trả một lần.
          </DialogDescription>
        </DialogHeader>
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-1.5">
          <dt className="text-muted-foreground">Thiết bị</dt>
          <dd className="font-semibold wrap-anywhere">{device.name}</dd>
          <dt className="text-muted-foreground">IP tĩnh</dt>
          <dd className="font-mono tabular-nums">
            {device.staticIp ?? "Động"}
          </dd>
        </dl>
        <div className="flex flex-wrap gap-2">
          <Button
            onClick={() => {
              download(yaml);
              setSaved(true);
              setAsking(false);
            }}
          >
            <Download aria-hidden="true" />
            Tải veilnet.yaml
          </Button>
          <Button
            variant="outline"
            aria-expanded={qr}
            onClick={() => setQr(!qr)}
          >
            <QrCode aria-hidden="true" />
            {qr ? "Ẩn mã QR" : "Hiện mã QR"}
          </Button>
        </div>
        {qr && (
          <div className="w-fit animate-in justify-self-center overflow-hidden rounded-lg border duration-250 ease-out fade-in motion-safe:zoom-in-95">
            <QRCodeSVG
              value={yaml}
              size={224}
              marginSize={3}
              title="Mã QR cấu hình VPN"
            />
          </div>
        )}
        {asking ? (
          <div className="grid gap-3">
            <ErrorText>
              Bạn chưa tải cấu hình. Nếu đóng bây giờ, khóa riêng sẽ mất và phải
              tạo lại thiết bị.
            </ErrorText>
            <DialogFooter>
              <Button
                variant="outline"
                autoFocus
                onClick={() => setAsking(false)}
              >
                Quay lại
              </Button>
              <Button variant="destructive" onClick={modal.close}>
                Đóng, bỏ cấu hình
              </Button>
            </DialogFooter>
          </div>
        ) : (
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => modal.root.onOpenChange(false)}
            >
              Đóng
            </Button>
          </DialogFooter>
        )}
      </DialogContent>
    </Dialog>
  );
}

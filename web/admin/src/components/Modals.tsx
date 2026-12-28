import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type ComponentProps,
  type FormEvent,
  type ReactNode,
} from "react";
import { ErrorText } from "@/components/Feedback";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { LEAVE, useAction } from "@/lib/hooks";

export const focusTitle = () => document.getElementById("page-title")?.focus();

/**
 * Hộp thoại được gắn khi cần và tự gỡ sau khi chạy xong hiệu ứng đóng.
 * `locked` chặn mọi đường thoát (Esc, đổi trang bằng nút Back, đóng tab) và gọi
 * `onBlocked` thay vào đó.
 */
export function useModal({
  onClosed,
  locked = false,
  onBlocked,
}: {
  onClosed: () => void;
  locked?: boolean;
  onBlocked?: () => void;
}) {
  const [open, setOpen] = useState(true);
  const [opener] = useState(() => document.activeElement);
  const closing = useRef(false);
  const close = useCallback(() => {
    closing.current = true;
    setOpen(false);
  }, []);

  useEffect(() => {
    if (!locked) return;
    const keepPage = (event: Event) => {
      event.preventDefault();
      onBlocked?.();
    };
    const keepTab = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener(LEAVE, keepPage);
    window.addEventListener("beforeunload", keepTab);
    return () => {
      window.removeEventListener(LEAVE, keepPage);
      window.removeEventListener("beforeunload", keepTab);
    };
  }, [locked, onBlocked]);

  return {
    close,
    root: {
      open,
      onOpenChange: (next: boolean) => {
        if (next) return;
        if (locked) onBlocked?.();
        else close();
      },
    },
    content: {
      // Esc khi đang gõ dấu tiếng Việt chỉ hủy từ đang gõ, không đóng hộp thoại.
      onEscapeKeyDown: (event: KeyboardEvent) => {
        if (event.isComposing) event.preventDefault();
      },
      onCloseAutoFocus: (event: Event) => {
        event.preventDefault();
        // StrictMode gỡ gắn thử một lần khi mở; chỉ xử lý khi đóng thật.
        if (!closing.current) return;
        if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
        else focusTitle();
        onClosed();
      },
    },
  };
}

/** Trả về hàm thì hàm đó chạy sau khi hộp thoại đã đóng hẳn. */
type Submit = (data: FormData) => Promise<void | (() => void)>;

function useSubmit(onSubmit: Submit, onClosed: () => void) {
  const action = useAction();
  const after = useRef<void | (() => void)>(undefined);
  const modal = useModal({
    locked: action.busy,
    onClosed: () => {
      onClosed();
      after.current?.();
    },
  });
  const submit = (data: FormData) =>
    void action.run(async () => {
      after.current = await onSubmit(data);
      modal.close();
    });
  return { ...action, modal, submit };
}

export function FormDialog({
  title,
  description,
  submitLabel,
  onSubmit,
  onClosed,
  children,
}: {
  title: string;
  description: string;
  submitLabel: string;
  onSubmit: Submit;
  onClosed: () => void;
  children: ReactNode;
}) {
  const { busy, error, modal, submit } = useSubmit(onSubmit, onClosed);
  return (
    <Dialog {...modal.root}>
      <DialogContent
        {...modal.content}
        // Bấm nền không đóng để khỏi mất nội dung đang nhập.
        onInteractOutside={(event) => event.preventDefault()}
      >
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <form
          className="grid gap-4"
          onSubmit={(event: FormEvent<HTMLFormElement>) => {
            event.preventDefault();
            submit(new FormData(event.currentTarget));
          }}
        >
          {children}
          {error && <ErrorText>{error}</ErrorText>}
          <DialogFooter className="pt-1">
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={modal.close}
            >
              Hủy
            </Button>
            <Button busy={busy}>{submitLabel}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function ConfirmDialog({
  title,
  description,
  confirmLabel,
  danger = false,
  onConfirm,
  onClosed,
}: {
  title: string;
  description: string;
  confirmLabel: string;
  danger?: boolean;
  onConfirm: () => Promise<void | (() => void)>;
  onClosed: () => void;
}) {
  const { busy, error, modal, submit } = useSubmit(onConfirm, onClosed);
  return (
    <AlertDialog {...modal.root}>
      <AlertDialogContent {...modal.content} className="max-w-md">
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        {error && <ErrorText>{error}</ErrorText>}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>Hủy</AlertDialogCancel>
          <Button
            variant={danger ? "destructive" : "default"}
            busy={busy}
            onClick={() => submit(new FormData())}
          >
            {confirmLabel}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

export function Field({
  label,
  hint,
  ...props
}: ComponentProps<"input"> & { label: string; hint?: string }) {
  const id = useId();
  return (
    <div className="grid gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        aria-describedby={hint ? id + "-hint" : undefined}
        {...props}
      />
      {hint && (
        <p id={id + "-hint"} className="text-xs text-muted-foreground">
          {hint}
        </p>
      )}
    </div>
  );
}

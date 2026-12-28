import {
  createContext,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type RefObject,
} from "react";
import { flushSync } from "react-dom";

export const message = (err: unknown) =>
  err instanceof Error ? err.message : "Không thể kết nối đến API quản trị.";

/**
 * Tải dữ liệu; đổi `load` thì bỏ dữ liệu cũ, còn làm mới thì giữ nguyên dữ liệu
 * đang hiện cho tới khi có kết quả. `every` là chu kỳ tự làm mới (ms), `first`
 * là khoảng chờ trước lần làm mới đầu tiên.
 */
export function useData<T>(
  load: () => Promise<T>,
  every?: number,
  first = every,
) {
  const [state, setState] = useState<{
    load: () => Promise<T>;
    data?: T;
    error: string;
  }>();
  const [version, setVersion] = useState(0);
  const [refreshing, setRefreshing] = useState(false);
  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    void load()
      .then(
        (data) => ({ load, data, error: "" }),
        (err: unknown) => ({ load, data: undefined, error: message(err) }),
      )
      .then((next) => {
        if (!active) return;
        setState(next);
        setRefreshing(false);
        const delay = version === 0 ? first : every;
        if (delay)
          timer = window.setTimeout(() => setVersion((n) => n + 1), delay);
      });
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [load, version, every, first]);
  const refresh = useCallback(() => {
    setRefreshing(true);
    setVersion((n) => n + 1);
  }, []);
  const current = state?.load === load ? state : undefined;
  return {
    data: current?.data,
    error: current?.error ?? "",
    pending: !current,
    refreshing,
    refresh,
  };
}

export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const running = useRef(false);
  const run = async (action: () => Promise<void>) => {
    // Chặn ngay bằng ref vì hai lần bấm liền nhau xảy ra trước khi render lại.
    if (running.current) return;
    running.current = true;
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (err) {
      setError(message(err));
    } finally {
      running.current = false;
      setBusy(false);
    }
  };
  return { busy, error, run };
}

export function useSize(ref: RefObject<HTMLElement | null>) {
  const [size, setSize] = useState({ width: 0, height: 0 });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () =>
      setSize({ width: el.clientWidth, height: el.clientHeight });
    const observer = new ResizeObserver(measure);
    measure();
    observer.observe(el);
    return () => observer.disconnect();
  }, [ref]);
  return size;
}

/** Đang chuyển cảnh từ màn đăng nhập: phần dựng nặng nên chờ để khỏi khựng. */
export const Entering = createContext(false);

export const reducedMotion = () =>
  window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Đổi màn hình bằng View Transitions; trình duyệt không hỗ trợ thì đổi ngay. */
export function withTransition(update: () => void) {
  if (!document.startViewTransition || reducedMotion()) update();
  else document.startViewTransition(() => flushSync(update));
}

/** Phát trước khi đổi trang; nơi đang giữ dữ liệu chưa lưu gọi preventDefault để ở lại. */
export const LEAVE = "veilnet-leave";

const NOTIFY = "veilnet-notify";

export const notify = (text: string) =>
  window.dispatchEvent(new CustomEvent(NOTIFY, { detail: text }));

export function useNotice() {
  const [notice, setNotice] = useState<{ id: number; text: string }>();
  useEffect(() => {
    let timer: number | undefined;
    const show = (event: Event) => {
      window.clearTimeout(timer);
      setNotice({
        id: Date.now(),
        text: String((event as CustomEvent<unknown>).detail),
      });
      timer = window.setTimeout(() => setNotice(undefined), 5000);
    };
    window.addEventListener(NOTIFY, show);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener(NOTIFY, show);
    };
  }, []);
  return notice;
}

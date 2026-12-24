import { useEffect, useLayoutEffect, useRef, type FormEvent } from "react";
import { Shield } from "lucide-react";
import { api, ApiError } from "@/api";
import { ErrorText } from "@/components/Feedback";
import { Field, focusTitle } from "@/components/Modals";
import { Packets } from "@/components/TunnelMap";
import { Button } from "@/components/ui/button";
import { message, reducedMotion, useAction, useSize } from "@/lib/hooks";

const CARD = 400;

/**
 * Các đường đi hết màn hình và luồn sau thẻ đăng nhập, nên thẻ cao thêm khi báo
 * lỗi cũng không làm đường hở ra. Màn hẹp thì đường chạy dọc.
 */
function tunnels(width: number, height: number) {
  const vertical = width < 640;
  const [length, breadth] = vertical ? [height, width] : [width, height];
  // Nửa chiều dài phần nằm sau thẻ; thẻ dọc luôn cao hơn 360px.
  const gate = vertical ? 180 : CARD / 2;
  const middle = length / 2;
  const side = middle - gate;
  const spread = vertical
    ? breadth * 0.34
    : Math.min(breadth * 0.2, side * 0.5);
  const at = (along: number, across: number) =>
    vertical ? `${across} ${along}` : `${along} ${across}`;
  return (vertical ? [-1, 0, 1] : [-2, -1, 0, 1, 2]).map((k) => {
    const far = breadth / 2 + k * spread;
    const near = breadth / 2 + k * 30;
    const bend = side * 0.5;
    return [
      `M ${at(-12, far)}`,
      `C ${at(bend, far)} ${at(bend, near)} ${at(side, near)}`,
      `L ${at(length - side, near)}`,
      `C ${at(length - bend, near)} ${at(length - bend, far)} ${at(length + 12, far)}`,
    ].join(" ");
  });
}

function Tunnels({
  width,
  height,
  busy,
}: {
  width: number;
  height: number;
  busy: boolean;
}) {
  const svg = useRef<SVGSVGElement>(null);
  useEffect(() => {
    // Đổi playbackRate thay vì thời lượng để gói tin tăng tốc mà không nhảy chỗ.
    for (const animation of svg.current?.getAnimations({ subtree: true }) ?? [])
      animation.updatePlaybackRate(busy ? 4 : 1);
  }, [busy]);
  return (
    <svg
      ref={svg}
      width={width}
      height={height}
      className="absolute inset-0"
      aria-hidden="true"
    >
      {tunnels(width, height).map((path, i) => (
        <g key={i}>
          <path
            d={path}
            fill="none"
            strokeWidth={9}
            className="stroke-tunnel opacity-40"
          />
          <Packets
            path={path}
            value={1}
            delay={i * -1.3}
            className="stroke-traffic"
          />
          {i % 2 === 1 && (
            <Packets
              path={path}
              value={1}
              reverse
              delay={i * -0.8}
              className="stroke-traffic-soft"
            />
          )}
        </g>
      ))}
    </svg>
  );
}

const LEAVE_MS = 1000;

/**
 * Thẻ trượt sang phải và nhòe dần cùng các đường hầm, nền rút về bên trái đúng
 * bằng thanh bên rồi mờ đi, để lộ trang quản trị đã dựng sẵn phía dưới đang nét
 * dần. Kết thúc bằng hẹn giờ nên không kẹt khi tab bị ẩn. Trả về hàm hủy.
 */
function leave(card: HTMLElement, backdrop: HTMLElement, onLeft: () => void) {
  const still = reducedMotion();
  const duration = still ? 120 : LEAVE_MS;
  const options: KeyframeAnimationOptions = {
    duration,
    easing: "cubic-bezier(0.45, 0.05, 0.2, 1)",
    fill: "forwards",
  };
  // Gói tin đứng yên để trình duyệt khỏi vẽ lại cả lớp nhòe ở mỗi khung hình.
  for (const packet of backdrop.getAnimations({ subtree: true }))
    packet.pause();
  const aside = document.querySelector("aside");
  const sidebar = aside?.offsetWidth ?? 0;
  const desktop = sidebar < window.innerWidth / 2;
  const animations = still
    ? [card, backdrop].map((el) => el.animate({ opacity: [1, 0] }, options))
    : [
        card.animate(
          {
            transform: [
              "none",
              `translateX(${(window.innerWidth + card.offsetWidth) / 2 + 40}px)`,
            ],
          },
          options,
        ),
        // Giữ thẻ đặc lúc đầu để chữ hai màn không chồng lên nhau.
        card.animate(
          [
            { opacity: 1 },
            { opacity: 1, offset: 0.35 },
            { opacity: 0, offset: 0.7 },
            { opacity: 0 },
          ],
          { duration, fill: "forwards" },
        ),
        ...[card, backdrop.querySelector("svg")].flatMap((el) =>
          el
            ? el.animate(
                [
                  { filter: "blur(0px)" },
                  { filter: "blur(28px)", offset: 0.6 },
                  { filter: "blur(28px)" },
                ],
                { duration, fill: "forwards" },
              )
            : [],
        ),
        // Trang quản trị bên dưới thì ngược lại: đang nhòe rồi nét dần.
        ...[aside?.parentElement].flatMap((el) =>
          el
            ? el.animate(
                [
                  { filter: "blur(28px)" },
                  { filter: "blur(28px)", offset: 0.4, easing: "ease-out" },
                  { filter: "blur(0px)" },
                ],
                { duration },
              )
            : [],
        ),
        desktop
          ? backdrop.animate(
              [
                { clipPath: "inset(0 0 0 0)", opacity: 1 },
                {
                  clipPath: `inset(0 calc(100% - ${sidebar}px) 0 0)`,
                  opacity: 1,
                  offset: 0.7,
                },
                {
                  clipPath: `inset(0 calc(100% - ${sidebar}px) 0 0)`,
                  opacity: 0,
                },
              ].map((frame) => ({ ...frame, easing: String(options.easing) })),
              { duration, fill: "forwards" },
            )
          : backdrop.animate({ opacity: [1, 0] }, options),
      ];
  const timer = window.setTimeout(onLeft, duration);
  return () => {
    window.clearTimeout(timer);
    for (const animation of animations) animation.cancel();
  };
}

export function Login({
  leaving,
  onSignedIn,
  onLeft,
}: {
  leaving: boolean;
  onSignedIn: (name: string) => void;
  onLeft: () => void;
}) {
  const action = useAction();
  const screen = useRef<HTMLDivElement>(null);
  const backdrop = useRef<HTMLDivElement>(null);
  const card = useRef<HTMLFormElement>(null);
  const { width, height } = useSize(screen);
  useLayoutEffect(() => {
    if (!leaving || !card.current || !backdrop.current) return;
    focusTitle();
    return leave(card.current, backdrop.current, onLeft);
  }, [leaving, onLeft]);
  const signIn = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    void action.run(async () => {
      try {
        const { admin } = await api<{ admin: { username: string } }>(
          "/auth/login",
          "POST",
          {
            username: String(data.get("username")).trim(),
            password: String(data.get("password")),
          },
        );
        form.reset();
        onSignedIn(admin.username);
      } catch (err) {
        if (err instanceof ApiError && err.status === 401)
          throw new Error("Tên đăng nhập hoặc mật khẩu không đúng.", {
            cause: err,
          });
        throw new Error(message(err), { cause: err });
      }
    });
  };
  return (
    <main
      inert={leaving}
      className="fixed inset-0 z-50 overflow-x-hidden overflow-y-auto"
    >
      {!leaving && <title>Đăng nhập · VeilNet Admin</title>}
      <div
        ref={screen}
        className="relative grid min-h-full place-items-center overflow-hidden px-4 py-6"
      >
        <div ref={backdrop} className="absolute inset-0 bg-sidebar">
          {width > 0 && (
            <Tunnels width={width} height={height} busy={action.busy} />
          )}
        </div>
        <form
          ref={card}
          className="relative grid w-full max-w-100 animate-in gap-5 rounded-xl bg-card p-6 shadow-xl duration-300 ease-out fade-in motion-safe:zoom-in-95 sm:p-8"
          onSubmit={signIn}
        >
          <p className="flex items-center gap-2 text-lg font-bold">
            <Shield className="size-6 text-primary" aria-hidden="true" />
            VeilNet
          </p>
          <div>
            <h1 className="text-2xl font-bold">Đăng nhập</h1>
            <p className="mt-1 text-muted-foreground">
              Dùng tài khoản quản trị để tiếp tục.
            </p>
          </div>
          <Field
            label="Tên đăng nhập"
            name="username"
            autoComplete="username"
            required
          />
          <Field
            label="Mật khẩu"
            name="password"
            type="password"
            autoComplete="current-password"
            required
          />
          {action.error && <ErrorText>{action.error}</ErrorText>}
          <Button busy={action.busy}>Đăng nhập</Button>
        </form>
      </div>
    </main>
  );
}

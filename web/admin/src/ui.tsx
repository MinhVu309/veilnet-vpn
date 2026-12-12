import { useCallback, useEffect, useState, type ReactNode } from "react";

export function useData<T>(load: () => Promise<T>) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  const [pending, setPending] = useState(true);
  const [version, setVersion] = useState(0);
  useEffect(() => {
    let active = true;
    load()
      .then(
        (value) => {
          if (active) {
            setData(value);
            setError("");
          }
        },
        (err: unknown) => {
          if (active) {
            setData(undefined);
            setError(message(err));
          }
        },
      )
      .finally(() => {
        if (active) setPending(false);
      });
    return () => {
      active = false;
    };
  }, [load, version]);
  const refresh = useCallback(() => {
    setPending(true);
    setVersion((n) => n + 1);
  }, []);
  return {
    data,
    error,
    pending,
    refresh,
  };
}

export const message = (err: unknown) =>
  err instanceof Error ? err.message : "Không thể kết nối đến API quản trị.";

export function Load({
  pending,
  error,
  children,
}: {
  pending: boolean;
  error: string;
  children: ReactNode;
}) {
  if (pending) return <p role="status">Đang tải…</p>;
  if (error)
    return (
      <p className="error" role="alert">
        {error}
      </p>
    );
  return <>{children}</>;
}

export function Table({
  columns,
  rows,
}: {
  columns: string[];
  rows: { id: string | number; cells: ReactNode[] }[];
}) {
  if (!rows.length) return <p className="empty">Chưa có dữ liệu.</p>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c} scope="col">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map(({ id, cells }) => (
            <tr key={id}>
              {cells.map((cell, i) => (
                <td key={columns[i]}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  return {
    busy,
    error,
    run: async (action: () => Promise<void>) => {
      setBusy(true);
      setError("");
      try {
        await action();
      } catch (err) {
        setError(message(err));
      } finally {
        setBusy(false);
      }
    },
  };
}

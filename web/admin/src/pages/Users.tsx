import { useCallback, useState } from "react";
import { Plus } from "lucide-react";
import { api, type List, type User } from "@/api";
import { DataTable, Pager, TableSkeleton } from "@/components/DataTable";
import { Empty, Load, StatusBadge } from "@/components/Feedback";
import { ConfirmDialog, Field, FormDialog } from "@/components/Modals";
import { PageIntro } from "@/components/Page";
import { Button } from "@/components/ui/button";
import { notify, useData } from "@/lib/hooks";

const LIMIT = 50;

export function Users() {
  const [offset, setOffset] = useState(0);
  const query = useData(
    useCallback(
      () => api<List<User>>("/users?limit=" + LIMIT + "&offset=" + offset),
      [offset],
    ),
  );
  const [edited, setEdited] = useState<User | "new">();
  const [toggled, setToggled] = useState<User>();
  const users = query.data?.items ?? [];
  const current = edited === "new" ? undefined : edited;

  const save = async (data: FormData) => {
    const fullName = String(data.get("fullName")).trim();
    const note = String(data.get("note") ?? "");
    await api(
      current ? "/users/" + encodeURIComponent(current.id) : "/users",
      current ? "PATCH" : "POST",
      {
        fullName,
        email: String(data.get("email")).trim(),
        ...(!current
          ? { enabled: true, note }
          : note !== (current.note ?? "")
            ? { note }
            : {}),
      },
    );
    // Người mới nằm đầu danh sách nên quay về trang đầu để thấy ngay.
    if (!current) setOffset(0);
    query.refresh();
    return () =>
      notify((current ? "Đã lưu " : "Đã thêm người dùng ") + fullName + ".");
  };

  const toggle = async (user: User) => {
    await api("/users/" + encodeURIComponent(user.id), "PATCH", {
      enabled: !user.enabled,
    });
    query.refresh();
    return () =>
      notify((user.enabled ? "Đã khóa " : "Đã mở khóa ") + user.fullName + ".");
  };

  const addButton = (
    <Button onClick={() => setEdited("new")}>
      <Plus aria-hidden="true" />
      Thêm người dùng
    </Button>
  );

  return (
    <>
      <PageIntro action={addButton}>
        Quản lý tài khoản và quyền truy cập VeilNet.
      </PageIntro>
      <Load {...query} skeleton={<TableSkeleton />}>
        {users.length === 0 ? (
          <Empty>
            {offset === 0
              ? "Chưa có người dùng. Thêm người dùng trước, rồi tạo thiết bị cho họ ở trang Thiết bị."
              : "Trang này không còn người dùng."}
          </Empty>
        ) : (
          <DataTable
            columns={[
              { label: "Họ tên" },
              { label: "Email" },
              { label: "Trạng thái" },
              { label: "Thao tác", end: true },
            ]}
            rows={users.map((u) => ({
              id: u.id,
              cells: [
                <>
                  <span className="font-semibold">{u.fullName}</span>
                  {u.note && (
                    <span className="block max-w-[44ch] truncate text-xs text-muted-foreground">
                      {u.note}
                    </span>
                  )}
                </>,
                u.email,
                <StatusBadge
                  on={u.enabled}
                  label={u.enabled ? "Hoạt động" : "Đã khóa"}
                />,
                <div className="flex justify-end gap-2">
                  <Button
                    variant="outline"
                    aria-label={"Sửa " + u.fullName}
                    onClick={() => setEdited(u)}
                  >
                    Sửa
                  </Button>
                  <Button
                    variant="outline"
                    className="min-w-23"
                    aria-label={(u.enabled ? "Khóa " : "Mở khóa ") + u.fullName}
                    onClick={() => setToggled(u)}
                  >
                    {u.enabled ? "Khóa" : "Mở khóa"}
                  </Button>
                </div>,
              ],
            }))}
          />
        )}
        <Pager
          offset={offset}
          limit={LIMIT}
          count={users.length}
          total={query.data?.total}
          onChange={setOffset}
        />
      </Load>
      {edited && (
        <FormDialog
          title={current ? "Sửa người dùng" : "Thêm người dùng"}
          description={
            current
              ? "Thay đổi có hiệu lực ngay sau khi lưu."
              : "Tài khoản mới ở trạng thái Hoạt động."
          }
          submitLabel={current ? "Lưu thay đổi" : "Thêm người dùng"}
          onSubmit={save}
          onClosed={() => setEdited(undefined)}
        >
          <Field
            label="Họ tên"
            name="fullName"
            required
            autoComplete="off"
            defaultValue={current?.fullName}
          />
          <Field
            label="Email"
            type="email"
            name="email"
            required
            autoComplete="off"
            defaultValue={current?.email}
          />
          <Field
            label="Ghi chú"
            name="note"
            autoComplete="off"
            defaultValue={current?.note ?? ""}
          />
        </FormDialog>
      )}
      {toggled && (
        <ConfirmDialog
          title={
            (toggled.enabled ? "Khóa " : "Mở khóa ") + toggled.fullName + "?"
          }
          description={
            toggled.enabled
              ? "Các phiên đang mở của người dùng này sẽ bị ngắt. Mọi thiết bị của họ không kết nối lại được cho đến khi mở khóa."
              : "Các thiết bị đang được cho phép của người dùng này sẽ kết nối lại được."
          }
          confirmLabel="Xác nhận"
          danger={toggled.enabled}
          onConfirm={() => toggle(toggled)}
          onClosed={() => setToggled(undefined)}
        />
      )}
    </>
  );
}

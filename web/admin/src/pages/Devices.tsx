import { useCallback, useId, useState } from "react";
import { Plus } from "lucide-react";
import { api, date, type Device, type List, type User } from "@/api";
import { ConfigDialog } from "@/components/ConfigDialog";
import { DataTable, TableSkeleton } from "@/components/DataTable";
import { Empty, Load, StatusBadge } from "@/components/Feedback";
import { ConfirmDialog, Field, FormDialog } from "@/components/Modals";
import { PageIntro } from "@/components/Page";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { notify, useData } from "@/lib/hooks";

const ownersPageSize = 50;

async function loadOwners() {
  const first = await api<List<User>>("/users?limit=" + ownersPageSize);
  const users = new Map(first.items.map((user) => [user.id, user]));
  for (
    let offset = ownersPageSize;
    offset < (first.total ?? first.items.length);
    offset += ownersPageSize
  ) {
    const page = await api<List<User>>(
      "/users?limit=" + ownersPageSize + "&offset=" + offset,
    );
    for (const user of page.items) users.set(user.id, user);
    if (page.items.length < ownersPageSize) break;
  }
  return [...users.values()];
}

function OwnerSelect({
  users,
  ...props
}: React.ComponentProps<"select"> & { users: User[] }) {
  const id = useId();
  return (
    <div className="grid gap-1.5">
      <Label htmlFor={id}>Chủ sở hữu</Label>
      <NativeSelect id={id} name="owner" {...props}>
        <option value="">Chọn người dùng</option>
        {users.map((u) => (
          <option key={u.id} value={u.id}>
            {u.fullName}
          </option>
        ))}
      </NativeSelect>
    </div>
  );
}

export function Devices() {
  const users = useData(loadOwners);
  const [owner, setOwner] = useState("");
  const [creating, setCreating] = useState(false);
  const [toggled, setToggled] = useState<Device>();
  const [editingIp, setEditingIp] = useState<Device>();
  // Khóa riêng chỉ nằm ở đây, bị xóa ngay khi hộp thoại cấu hình đóng.
  const [secret, setSecret] = useState<{ device: Device; yaml: string }>();
  const query = useData(
    useCallback(
      () =>
        owner
          ? api<List<Device>>(
              "/users/" + encodeURIComponent(owner) + "/devices",
            )
          : Promise.resolve({ items: [] }),
      [owner],
    ),
  );
  const devices = (query.data?.items ?? []).filter((d) => d.userId === owner);

  const create = async (data: FormData) => {
    const ownerId = String(data.get("owner"));
    const staticIp = String(data.get("ip") ?? "").trim();
    const { device, clientConfig } = await api<{
      device: Device;
      clientConfig?: string;
    }>("/users/" + encodeURIComponent(ownerId) + "/devices", "POST", {
      name: String(data.get("name")).trim(),
      publicKey: String(data.get("key")).trim(),
      ...(staticIp ? { staticIp } : {}),
    });
    setOwner(ownerId);
    query.refresh();
    return () => {
      if (clientConfig) setSecret({ device, yaml: clientConfig });
      else notify("Đã tạo thiết bị " + device.name + ".");
    };
  };

  const saveIp = async (device: Device, data: FormData) => {
    const staticIp = String(data.get("ip") ?? "").trim() || null;
    await api("/devices/" + encodeURIComponent(device.id), "PATCH", {
      staticIp,
    });
    query.refresh();
    return () =>
      notify(
        device.name +
          (staticIp ? " dùng IP tĩnh " + staticIp + "." : " dùng IP động."),
      );
  };

  const toggle = async (device: Device) => {
    await api("/devices/" + encodeURIComponent(device.id), "PATCH", {
      enabled: !device.enabled,
    });
    if (device.enabled && device.id === secret?.device.id) setSecret(undefined);
    query.refresh();
    return () =>
      notify((device.enabled ? "Đã khóa " : "Đã mở khóa ") + device.name + ".");
  };

  return (
    <>
      <PageIntro
        action={
          <Button disabled={!users.data} onClick={() => setCreating(true)}>
            <Plus aria-hidden="true" />
            Tạo thiết bị
          </Button>
        }
      >
        Cấp cấu hình VPN và quản lý IP của thiết bị.
      </PageIntro>
      <Load {...users} skeleton={<TableSkeleton rows={3} />}>
        <div className="max-w-sm">
          <OwnerSelect
            users={users.data ?? []}
            value={owner}
            onChange={(event) => setOwner(event.target.value)}
          />
        </div>
        {!owner ? (
          <Empty>
            {users.data?.length
              ? "Chọn người dùng để xem thiết bị của họ."
              : "Chưa có người dùng. Thêm người dùng trước khi tạo thiết bị."}
          </Empty>
        ) : (
          <Load {...query} skeleton={<TableSkeleton rows={3} />}>
            {devices.length === 0 ? (
              <Empty>
                Người dùng này chưa có thiết bị. Bấm Tạo thiết bị để cấp cấu
                hình VPN.
              </Empty>
            ) : (
              <DataTable
                key={owner}
                columns={[
                  { label: "Thiết bị" },
                  { label: "IP tĩnh" },
                  { label: "Trạng thái" },
                  { label: "Truy cập gần nhất" },
                  { label: "Thao tác", end: true },
                ]}
                rows={devices.map((d) => ({
                  id: d.id,
                  cells: [
                    <span className="font-semibold">{d.name}</span>,
                    d.staticIp ? (
                      <span className="font-mono tabular-nums">
                        {d.staticIp}
                      </span>
                    ) : (
                      "Động"
                    ),
                    <StatusBadge
                      on={d.enabled}
                      label={d.enabled ? "Cho phép" : "Đã khóa"}
                    />,
                    d.lastSeenAt ? date(d.lastSeenAt) : "Chưa kết nối",
                    <div className="flex justify-end gap-2">
                      <Button
                        variant="outline"
                        aria-label={"Sửa IP của " + d.name}
                        onClick={() => setEditingIp(d)}
                      >
                        Sửa IP
                      </Button>
                      <Button
                        variant="outline"
                        className="min-w-23"
                        aria-label={(d.enabled ? "Khóa " : "Mở khóa ") + d.name}
                        onClick={() => setToggled(d)}
                      >
                        {d.enabled ? "Khóa" : "Mở khóa"}
                      </Button>
                    </div>,
                  ],
                }))}
              />
            )}
          </Load>
        )}
      </Load>
      {creating && (
        <FormDialog
          title="Tạo thiết bị"
          description="Cấp cấu hình để thiết bị kết nối vào VeilNet."
          submitLabel="Tạo thiết bị"
          onSubmit={create}
          onClosed={() => setCreating(false)}
        >
          <OwnerSelect users={users.data ?? []} defaultValue={owner} required />
          <Field
            label="Tên thiết bị"
            name="name"
            required
            maxLength={120}
            autoComplete="off"
          />
          <Field
            label="IP tĩnh (tùy chọn)"
            name="ip"
            placeholder="10.8.0.10"
            hint="Để trống thì máy chủ cấp IP động."
            className="font-mono"
            autoComplete="off"
          />
          <Field
            label="Khóa công khai (tùy chọn)"
            name="key"
            hint="Để trống thì máy chủ sinh cặp khóa và trả cấu hình một lần."
            className="font-mono"
            autoComplete="off"
          />
        </FormDialog>
      )}
      {editingIp && (
        <FormDialog
          title={"Sửa IP của " + editingIp.name}
          description="Để trống để dùng IP động."
          submitLabel="Lưu IP"
          onSubmit={(data) => saveIp(editingIp, data)}
          onClosed={() => setEditingIp(undefined)}
        >
          <Field
            label="IP tĩnh"
            name="ip"
            placeholder="10.8.0.10"
            className="font-mono"
            autoComplete="off"
            defaultValue={editingIp.staticIp ?? ""}
          />
        </FormDialog>
      )}
      {toggled && (
        <ConfirmDialog
          title={(toggled.enabled ? "Khóa " : "Mở khóa ") + toggled.name + "?"}
          description={
            toggled.enabled
              ? "Phiên hiện tại sẽ bị ngắt. Thiết bị phải được mở khóa để kết nối lại."
              : "Thiết bị sẽ kết nối lại được bằng cấu hình đã cấp."
          }
          confirmLabel="Xác nhận"
          danger={toggled.enabled}
          onConfirm={() => toggle(toggled)}
          onClosed={() => setToggled(undefined)}
        />
      )}
      {secret && (
        <ConfigDialog
          device={secret.device}
          yaml={secret.yaml}
          onClosed={() => setSecret(undefined)}
        />
      )}
    </>
  );
}

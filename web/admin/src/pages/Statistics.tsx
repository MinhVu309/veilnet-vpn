import { useId, useState } from "react";
import { PageIntro } from "@/components/Page";
import { Summary } from "@/components/Summary";
import type { Range } from "@/components/TrafficChart";
import { TrafficPanel } from "@/components/TrafficPanel";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";

export function Statistics() {
  const [range, setRange] = useState<Range>("24h");
  const id = useId();
  return (
    <>
      <PageIntro>Theo dõi lưu lượng theo thời gian.</PageIntro>
      <Summary />
      <TrafficPanel
        range={range}
        height={360}
        table
        control={
          <div className="grid gap-1.5">
            <Label htmlFor={id}>Khoảng thời gian</Label>
            <NativeSelect
              id={id}
              value={range}
              onChange={(event) => setRange(event.target.value as Range)}
            >
              <option value="1h">1 giờ</option>
              <option value="24h">24 giờ</option>
              <option value="7d">7 ngày</option>
            </NativeSelect>
          </div>
        }
      />
    </>
  );
}

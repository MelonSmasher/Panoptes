import { useQuery } from "@tanstack/react-query";
import { Face, frontOf } from "../../../parts/Face";
import { useSearchApi } from "../../search/data/context";
import { portsQuery } from "../../search/data/queries";
import type { Switch } from "../data/types";

/** The switch as it is, with what's plugged in. There's nothing to draw before it was read. */
export function Front({ one }: { one: Switch }) {
  const { data } = useQuery({ ...portsQuery(useSearchApi(), one.deviceId), enabled: one.deviceId !== "", retry: false });
  // Nobody reads it at the moment, so that's how it was.
  const old = !["ok", "warning"].includes(one.state);
  return data && <span className={old ? "face--was" : undefined}><Face front={frontOf(data.ports)} size="medium" /></span>;
}

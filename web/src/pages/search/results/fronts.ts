import { useQueries } from "@tanstack/react-query";
import { frontOf, type Front } from "../../../parts/Face";
import { useSearchApi } from "../data/context";
import { portsQuery } from "../data/queries";

/** The faces of the switches that these results are plugged into. One that can't be read has none. */
export function useFronts(places: { switch: { id: string }; port: string }[]): (at?: { switch: { id: string }; port: string }) => Front | undefined {
  const api = useSearchApi();
  const ids = [...new Set(places.map((p) => p.switch.id))];
  const ports = useQueries({ queries: ids.map((id) => ({ ...portsQuery(api, id), retry: false })) });
  return (at) => {
    const found = at && ports[ids.indexOf(at.switch.id)]?.data;
    return found && frontOf(found.ports, at.port);
  };
}

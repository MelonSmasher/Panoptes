import { createClient } from "@connectrpc/connect";
import { timestampDate } from "@bufbuild/protobuf/wkt";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { useSession } from "../auth/SessionGate";
import { NotificationService } from "../gen/panoptes/api/v1/notification_pb";
import { duration } from "../parts/words";
import { useServices } from "../services";
import "./unheard.css";

/** Since when alerts have reached nobody, or null if they do. */
export function useUnheard() {
  const { transport, sample } = useServices();
  return useQuery({
    // Whatever changes about the channels asks again.
    queryKey: ["monitor", "state"],
    queryFn: async ({ signal }) => {
      const { unheardSince } = await createClient(NotificationService, transport).getAlertsState({}, { signal });
      return unheardSince ? timestampDate(unheardSince) : null;
    },
    enabled: !sample,
    refetchInterval: 60_000,
  });
}

export const unheardWords = (since: Date): string => `Nothing has got through any channel for ${duration((Date.now() - since.getTime()) / 1000)}.`;

/**
 * Says on every page that alerts reach nobody. If no channel works, there's no other way to tell anybody,
 * so everybody who's signed in sees it, until one works again. Where it's among what needs a look, it isn't here.
 */
export function Unheard() {
  const admin = useSession().session.role === "admin";
  const { data: since } = useUnheard();
  if (!since) return null;
  return (
    <p className="unheard" role="alert">
      <strong>Alerts reach nobody.</strong> {unheardWords(since)} {admin ? <Link to="/monitor/channels">See what's wrong</Link> : "Please tell an administrator."}
    </p>
  );
}

import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { SelectField } from "../../../parts/fields";
import { Log, LogRow } from "../../../parts/Log";
import { usePanels } from "../../../parts/Panels";
import { Section, useDone } from "../../../parts/Section";
import { useChoices } from "../../../parts/useChoices";
import { explainFailure } from "../../../parts/useSubmit";
import { counted } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { deliveriesQuery, notificationsQuery, useMonitorApi, useMonitorChange } from "../data/source";
import type { Delivery, DeliveryState } from "../data/types";
import "../../../parts/filterbar.css";
import "./sent.css";

const states: Record<DeliveryState, string> = {
  delivered: "Delivered",
  waiting: "On the way",
  failed: "Given up on",
  cancelled: "Dropped",
};

const isState = (value: string): value is DeliveryState => Object.hasOwn(states, value);

/** The alerts that went out, and what became of them. */
export function Sent() {
  const api = useMonitorApi();
  const [{ state, channel }, choose] = useChoices("state", "channel");
  const { data: notifications } = useQuery(notificationsQuery(api));
  const { data, error, refetch, fetchNextPage, hasNextPage, isFetchingNextPage, isPlaceholderData } = useInfiniteQuery({
    ...deliveriesQuery(api, { state: isState(state) ? state : undefined, channelId: channel || undefined }),
    placeholderData: (before) => before,
  });
  const deliveries = data?.pages.flatMap((page) => page.deliveries) ?? [];
  const channels = notifications?.channels ?? [];
  return (
    <Section title="Sent" intro="Each alert that was sent, and whether it arrived.">
      <form className="filterbar" role="search" aria-label="Filter the alerts" onSubmit={(event) => event.preventDefault()}>
        <SelectField label="What became of it" name="state" value={state} onChange={(e) => choose("state", e.target.value)}>
          <option value="">Anything</option>
          {Object.entries(states).map(([value, name]) => (
            <option key={value} value={value}>
              {name}
            </option>
          ))}
        </SelectField>
        <SelectField label="Channel" name="channel" value={channel} onChange={(e) => choose("channel", e.target.value)}>
          <option value="">Every channel</option>
          {channels.map(({ id, settings }) => (
            <option key={id} value={id}>
              {visible(settings.name)}
            </option>
          ))}
          {channel && !channels.some((c) => c.id === channel) && <option value={channel}>One channel</option>}
        </SelectField>
      </form>
      {data ? (
        deliveries.length > 0 ? (
          <Log
            items={deliveries}
            at={(delivery) => delivery.created}
            stale={isPlaceholderData}
            more={
              <>
                {error && <p role="alert">{explainFailure(error).message}</p>}
                {hasNextPage && (
                  <button className="button button--quiet" type="button" disabled={isFetchingNextPage} onClick={() => void fetchNextPage()}>
                    {isFetchingNextPage ? "Loading…" : "Show earlier alerts"}
                  </button>
                )}
              </>
            }
          >
            {(delivery) => <Row key={`${delivery.alertId} ${delivery.channel.id} ${delivery.target}`} delivery={delivery} />}
          </Log>
        ) : state || channel ? (
          <Notice title="No alerts match these filters">
            <button type="button" className="word" onClick={() => choose({ state: "", channel: "" })}>
              Clear filters
            </button>
          </Notice>
        ) : (
          <Notice title="No alerts yet">
            <p>Alerts appear here once a channel is told about something.</p>
          </Notice>
        )
      ) : error ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : (
        <p role="status">Loading the alerts…</p>
      )}
    </Section>
  );
}

function Row({ delivery }: { delivery: Delivery }) {
  const { title, digest, channel, target, state, attempts, next, created } = delivery;
  const retry = useMonitorChange((api, delivery: Delivery) => api.retry(delivery));
  const done = useDone();
  const again = async () => {
    await retry(delivery);
    done(`Trying again to deliver “${title}”.`);
  };
  const { buttons, panel } = usePanels(state === "failed" ? [{ name: "Try again", run: again }] : [], title);
  return (
    <LogRow at={created} aside={state === "failed" ? buttons : state === "waiting" && attempts > 0 ? "Trying again" : states[state]}>
      <p>
        <strong>
          <Untrusted text={title} />
        </strong>
        {digest && <span className="entry__aside"> (a digest)</span>}
      </p>
      <p className="entry__aside">
        Through <Untrusted text={channel.name} />
        {target && (
          <>
            {" to "}
            <Untrusted text={target} />
          </>
        )}
      </p>
      {state !== "delivered" && attempts > 0 && (
        <p className="entry__alarm">
          {state === "failed" ? "Given up on after " : "Failed "}
          {state === "failed" ? counted(attempts, "attempt") : counted(attempts, "time")}:{" "}
          <Untrusted text={delivery.error || `the answer was ${delivery.statusCode}`} />
          {next && (
            <>
              . The next try is <Ago date={next} />
            </>
          )}
        </p>
      )}
      {state === "cancelled" && <p>Its channel was changed or deleted before it got there.</p>}
      {panel}
    </LogRow>
  );
}

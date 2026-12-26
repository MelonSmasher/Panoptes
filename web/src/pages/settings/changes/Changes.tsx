import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { SelectField } from "../../../parts/fields";
import { Log, LogRow } from "../../../parts/Log";
import { Section } from "../../../parts/Section";
import { useChoices } from "../../../parts/useChoices";
import { explainFailure } from "../../../parts/useSubmit";
import { capital } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { limitsOf, periods } from "../../monitor/events/period";
import { changesQuery, partQuery, useSettingsApi } from "../data/source";
import type { ChangeEntry, ChangeFilter } from "../data/types";
import { Undo } from "./Undo";
import { detailWords, furtherDetails, kindName, kindOf, sentenceOf, shortName } from "./words";
import "../../../parts/filterbar.css";
import "./changes.css";

/** With more details than this, they're folded away. */
const mostDetails = 4;

/** Who changed what, for whoever has to find out how it came to this. */
export function Changes() {
  const api = useSettingsApi();
  const [chosen, choose] = useChoices("kind", "action", "by", "since", "object", "name");
  const { kind, action, by, since, object, name } = chosen;
  const filter = useMemo((): ChangeFilter => {
    const now = new Date(Math.floor(Date.now() / 60_000) * 60_000);
    return { kind: kind || undefined, action: action || undefined, user: by || undefined, object: (kind && object) || undefined, ...limitsOf(since, now) };
  }, [kind, action, by, since, object]);
  const { data, error, refetch, fetchNextPage, hasNextPage, isFetchingNextPage, isPlaceholderData } = useInfiniteQuery({ ...changesQuery(api, filter), placeholderData: (before) => before });
  const { data: users = [] } = useQuery(partQuery(api, "users"));
  const entries = data?.pages.flatMap((page) => page.entries) ?? [];
  const actions = data?.pages[0]?.actions ?? [];
  const kinds = [...new Set([...actions.map(kindOf), ...(kind ? [kind] : [])])];
  const filtered = Boolean(kind || action || by || since);
  return (
    <Section title="Log of changes" intro="Who changed what, signed in or downloaded something in the last two years.">
      <form className="filterbar" role="search" aria-label="Filter the changes" onSubmit={(event) => event.preventDefault()}>
        <SelectField
          label="About"
          name="kind"
          value={kind}
          onChange={(event) => choose({ kind: event.target.value, action: "", object: "", name: "" })}
        >
          <option value="">Everything</option>
          {kinds.map((one) => (
            <option key={one} value={one}>
              {kindName(one)}
            </option>
          ))}
        </SelectField>
        {kind && (
          <SelectField label="What was done" name="action" value={action} onChange={(event) => choose("action", event.target.value)}>
            <option value="">Anything</option>
            {actions
              .filter((one) => kindOf(one) === kind)
              .map((one) => (
                <option key={one} value={one}>
                  {shortName(one)}
                </option>
              ))}
          </SelectField>
        )}
        <SelectField label="Who" name="by" value={by} onChange={(event) => choose("by", event.target.value)}>
          <option value="">Anybody</option>
          {users.map((user) => (
            <option key={user.id} value={user.id}>
              {visible(user.username)}
            </option>
          ))}
          {by && !users.some((user) => user.id === by) && <option value={by}>Somebody who's gone</option>}
        </SelectField>
        <SelectField label="When" name="since" value={since} onChange={(event) => choose("since", event.target.value)}>
          {periods.map(({ value, name }) => (
            <option key={value} value={value}>
              {name}
            </option>
          ))}
        </SelectField>
      </form>
      {kind && object && (
        <p className="filterbar__check">
          <span>
            {kind === "devices" ? "Only this one change, and what took it back." : <>Only about <Untrusted text={name || "one of them"} />.</>}
          </span>
          <button
            className="filterbar__clear"
            type="button"
            onClick={() => choose({ object: "", name: "" })}
          >
            Show all of them
          </button>
        </p>
      )}
      {data ? (
        entries.length > 0 ? (
          <Log
            items={entries}
            at={(entry) => entry.at}
            stale={isPlaceholderData}
            more={
              <>
                {error && <p role="alert">{explainFailure(error).message}</p>}
                {hasNextPage && (
                  <button className="word" type="button" disabled={isFetchingNextPage} onClick={() => void fetchNextPage()}>
                    {isFetchingNextPage ? "Loading…" : "Show earlier changes"}
                  </button>
                )}
              </>
            }
          >
            {(entry) => (
              <Row
                key={entry.id}
                entry={entry}
                onUndone={() => void refetch()}
                onObject={() => choose({ kind: kindOf(entry.action), action: "", object: entry.objectId, name: entry.objectName })}
              />
            )}
          </Log>
        ) : (
          <Notice title={filtered ? "Nothing in the log matches these filters" : "Nothing in the log yet"}>
            {filtered ? (
              <button type="button" className="word" onClick={() => choose({ kind: "", action: "", by: "", since: "", object: "", name: "" })}>
                Clear filters
              </button>
            ) : (
              <p>The first entry appears once somebody signs in or changes something.</p>
            )}
          </Notice>
        )
      ) : error ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : (
        <p role="status">Loading the changes…</p>
      )}
    </Section>
  );
}

function Row({ entry, onObject, onUndone }: { entry: ChangeEntry; onObject(): void; onUndone(): void }) {
  const { at, by, user, from, objectId, objectName } = entry;
  const [before, after] = sentenceOf(entry).split("{}") as [string, string?];
  const details = furtherDetails(entry).map(detailWords);
  const list = <Untrusted text={capital(details.join(", "))} />;
  return (
    <LogRow at={at} who={by === "user" ? <Untrusted text={user?.name || "Somebody who's gone"} /> : by === "host" ? "On the server" : entry.action === "user.sign_in_failed" ? "Somebody" : "Panoptes"} aside={from && <span className="mono"><Untrusted text={from} /></span>}>
      <p>
        {before}
        {after !== undefined &&
          (objectId ? (
            <button className="changes__object" type="button" title="Only show what was done to it" onClick={onObject}>
              <Untrusted text={objectName} />
            </button>
          ) : (
            <strong>
              <Untrusted text={objectName} />
            </strong>
          ))}
        {after}
      </p>
      {details.length > mostDetails ? (
        <details className="more changes__details">
          <summary>{details.length} details</summary>
          <p>{list}</p>
        </details>
      ) : (
        details.length > 0 && <p className="changes__details quiet">{list}</p>
      )}
      {kindOf(entry.action) === "devices" && !["devices.change_undone", "devices.names_dismissed"].includes(entry.action) && <Undo entry={entry} onUndone={onUndone} />}
    </LogRow>
  );
}

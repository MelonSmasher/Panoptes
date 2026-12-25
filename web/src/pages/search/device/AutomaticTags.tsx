import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { dayWords } from "../../../parts/dates";
import { QueryLink } from "../../../parts/QueryLink";
import { explainFailure } from "../../../parts/useSubmit";
import { counted } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import type { AutomaticTag, Device } from "../data/types";
import { Pivot } from "../parts/Pivot";

/** The tags that the device has because a search finds it, each with the search, and a way to say that it doesn't fit. */
export function AutomaticTags({ device: { id, automaticTags, edits: { tags } } }: { device: Device }) {
  const api = useSearchApi();
  const queries = useQueryClient();
  const edits = mayEdit(useSession().session);
  const [said, setSaid] = useState("");
  const status = useRef<HTMLParagraphElement>(null);
  const decline = useMutation({
    mutationFn: ({ ruleId, declined }: AutomaticTag) => api.declineTag(ruleId, id, !declined),
    onMutate: () => setSaid(""),
    onSuccess: (_, { tag, declined }) => {
      setSaid(declined ? `It gets the tag ${tag} again within a few minutes, if the search still finds it.` : `This search won't give it the tag ${tag} again.`);
      for (const key of ["device", "search", "count", "document"]) void queries.invalidateQueries({ queryKey: [key] });
    },
  });
  // The button that had the focus is gone then.
  useEffect(() => {
    if (said && document.activeElement === document.body) status.current?.focus();
  }, [said, automaticTags]);
  if (automaticTags.length === 0 && !said) return null;
  return (
    <div className="given-tags">
      <ul aria-label="Tags that it gets by itself">
        {automaticTags.map((one) => (
          <li key={`${one.ruleId} ${one.declined}`}>
            <span>
              {one.declined ? (
                <>
                  <Rule query={one.query} /> doesn't give it the tag <Untrusted text={one.tag} />, because somebody said so {dayWords(one.since)}
                </>
              ) : (
                <>
                  <span className="tag">
                    <Pivot filter="tag" value={one.tag} />
                  </span>{" "}
                  <Why tag={one} />
                  {tags.some((t) => t.toLowerCase() === one.tag.toLowerCase()) && ", and somebody gave it the tag too"}
                </>
              )}
            </span>
            {edits && (
              <button className="word" type="button" disabled={decline.isPending} onClick={() => decline.mutate(one)}>
                {one.declined ? "Allow it again" : "Take it off"}
                <span className="visually-hidden">: {visible(one.tag)}</span>
              </button>
            )}
          </li>
        ))}
      </ul>
      <p ref={status} role="status" tabIndex={-1}>
        <Untrusted text={said} />
      </p>
      {decline.error && (
        <p role="alert">
          <Untrusted text={explainFailure(decline.error).message} />
        </p>
      )}
    </div>
  );
}

const day = 86_400_000;

/** Why it has the tag. For a week in which the search doesn't find it, it keeps it. */
function Why({ tag: { query, missed } }: { tag: AutomaticTag }) {
  if (missed === 0) {
    return (
      <>
        because <Rule query={query} /> finds it
      </>
    );
  }
  if (missed >= 7 * day) {
    return (
      <>
        until it's clear whether <Rule query={query} /> finds it
      </>
    );
  }
  const hours = Math.max(1, Math.floor(missed / 3_600_000));
  return (
    <>
      because <Rule query={query} /> found it. It hasn't for {hours < 48 ? counted(hours, "hour") : counted(Math.floor(hours / 24), "day")}, and after 7 days the tag goes
    </>
  );
}

/** A rule's search, which leads to what it finds. */
function Rule({ query }: { query: string }) {
  return (
    <QueryLink className="mono" query={query}>
      <Untrusted text={query} />
    </QueryLink>
  );
}

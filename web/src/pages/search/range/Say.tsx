import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FocusEvent } from "react";
import { isChanged } from "../../../api/errors";
import { refreshed } from "../../../api/refreshed";
import { Choice, CodeField, LinesField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Mistake } from "../../../parts/useSubmit";
import { list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { useSearchApi } from "../data/context";
import type { RangeAddresses, Span } from "../data/rangeAddresses";
import type { SearchApi } from "../data/types";
import { useOpened } from "../../../parts/useOpened";

/** Changes what's said about a range, and has the page look again. */
export function useSaid<Args extends unknown[], Result>(change: (api: SearchApi, ...args: Args) => Promise<Result>) {
  const api = useSearchApi();
  const queries = useQueryClient();
  const { mutateAsync } = useMutation({
    mutationFn: (args: Args) => change(api, ...args),
    onSuccess: () => queries.invalidateQueries({ queryKey: ["range"] }),
    onError: (err) => (isChanged(err) ? refreshed(queries.invalidateQueries({ queryKey: ["range"] })) : undefined),
  });
  return (...args: Args) => mutateAsync(args);
}

const address = /^\d{1,3}(\.\d{1,3}){3}$/;

/** "192.0.2.100 to 192.0.2.199", "192.0.2.100-199" or a single address. The server says whether they're in the range. */
export function readSpan(line: string): Span | undefined {
  const [first = "", last = "", ...more] = line.trim().split(/\s*(?:-|–|\bto\b)\s*/i);
  const end = /^\.?\d{1,3}$/.test(last) ? first.replace(/\d+$/, last.replace(".", "")) : last || first;
  return more.length === 0 && address.test(first) && address.test(end) ? { first, last: end } : undefined;
}

export const spanText = ({ first, last }: Span): string => (first === last ? first : `${first} to ${last}`);

/** Reserves some addresses in a row. */
export function Reserve({ rangeId, start, close, done }: { rangeId: string; start?: Span; close(): void; done(message: string): void }) {
  const reserve = useSaid((api, which: Span, purpose: string) => api.reserve(rangeId, which, purpose));
  /** The one address that's meant, once somebody has written it. Nobody asks about half of one, or about many. */
  const [one, setOne] = useState(start && start.first === start.last ? start.first : "");
  function meant({ currentTarget: { form } }: FocusEvent<HTMLInputElement>) {
    const [first, last] = ["first", "last"].map((name) => String(new FormData(form!).get(name)).trim());
    setOne(last === "" || last === first ? first! : "");
  }
  return (
    <Form
      action="Reserve"
      busyAction="Reserving…"
      onCancel={close}
      submit={async (field) => {
        const made = await reserve({ first: field("first").trim(), last: field("last").trim() }, field("purpose").trim());
        done(`Reserved ${spanText(made)}.`);
        close();
      }}
    >
      <CodeField label="Address" name="first" defaultValue={start?.first} placeholder="192.0.2.40" required autoFocus={!start} onBlur={meant} />
      <CodeField label="Up to" name="last" defaultValue={start && start.last !== start.first ? start.last : ""} onBlur={meant} hint="Leave it empty for only one." />
      <TextField label="What it's for" name="purpose" maxLength={200} required autoFocus={start !== undefined} placeholder="The new file server" />
      {one && <InDns rangeId={rangeId} ip={one} />}
      <p>A DHCP server can still give these addresses out.</p>
    </Form>
  );
}

/** What DNS calls an address that somebody is about to take. A name is a warning, and none says little. */
function InDns({ rangeId, ip }: { rangeId: string; ip: string }) {
  const api = useSearchApi();
  const { data } = useQuery({ queryKey: ["dns", rangeId, ip], queryFn: ({ signal }) => api.dnsNames(rangeId, ip, signal), enabled: address.test(ip), retry: false, staleTime: 60_000 });
  if (!data || data.nobodyToAsk) return null;
  if (data.names.length > 0) {
    return (
      <p className="reserve__names" role="status">
        <strong>DNS has a name for it:</strong> {ip} is {visible(list(data.names))}.
      </p>
    );
  }
  return (
    <p className="quiet" role="status">
      {data.unanswered ? "DNS didn't answer." : `DNS has no name for ${ip}.`}
    </p>
  );
}

type Kind = "some" | "none" | "unknown";

/** Says which part DHCP gives out. */
export function DhcpPart({ rangeId, data, close, done }: { rangeId: string; data: RangeAddresses; close(): void; done(message: string): void }) {
  const set = useSaid((api, spans?: Span[], revision?: string) => api.setDhcpPart(rangeId, spans, revision));
  const api = useSearchApi();
  const about = ({ cidr, space, dhcpPart, dhcpRevision }: RangeAddresses) => ({ revision: dhcpRevision, cidr, space: space.name, spans: dhcpPart?.spans });
  const opened = useOpened(about(data), async () => about(await api.rangeAddresses(rangeId)), ({ cidr, space, spans }) => [
    { label: "Network", value: cidr },
    { label: "Address space", value: space },
    { label: "DHCP", value: !spans ? "Nobody has said" : spans.length > 0 ? spans.map(spanText).join("\n") : "There's none here" },
  ]);
  const { dhcpPart, dhcpHeard } = data;
  const { cidr } = opened.shown();
  const [kind, setKind] = useState<Kind>(dhcpPart ? (dhcpPart.spans.length > 0 ? "some" : "none") : "some");
  return (
    <Form
      action="Save"
      busyAction="Saving…"
      onCancel={close}
      opened={opened}
      submit={async (field) => {
        const lines = field("spans").split("\n").filter((l) => l.trim());
        const spans = lines.map((line) => {
          const read = readSpan(line);
          if (!read) throw new Mistake(`Write a part like 192.0.2.100 to 192.0.2.199. "${visible(line.trim())}" isn't one.`, "spans");
          return read;
        });
        if (kind === "some" && spans.length === 0) throw new Mistake("Say which addresses, or that there's no DHCP here.", "spans");
        await set(kind === "unknown" ? undefined : kind === "none" ? [] : spans, opened.revision());
        done(kind === "unknown" ? `Nobody has said what DHCP gives out in ${cidr}.` : kind === "none" ? `There's no DHCP in ${cidr}.` : `DHCP gives out ${list(spans.map(spanText))}.`);
        close();
      }}
    >
      <Choice
        label="DHCP"
        name="kind"
        value={kind}
        onChange={(next) => setKind(next as Kind)}
        options={[
          { value: "some", label: "It gives out some" },
          { value: "none", label: "There's none here" },
          { value: "unknown", label: "I don't know" },
        ]}
      />
      {kind === "some" && (
        <LinesField
          label="Which ones"
          name="spans"
          defaultValue={opened.first.spans?.map(spanText).join("\n")}
          placeholder="192.0.2.100 to 192.0.2.199"
          hint={`One part in each line.${dhcpHeard ? ` It was heard giving out some from ${dhcpHeard.first} to ${dhcpHeard.last}.` : ""}`}
        />
      )}
    </Form>
  );
}

/** Confirms or withdraws that all devices in this network can reach each other. */
export function AllReachable({ rangeId, data: { cidr, allReachable }, close, done }: { rangeId: string; data: RangeAddresses; close(): void; done(message: string): void }) {
  const set = useSaid((api, reachable: boolean) => api.setAllReachable(rangeId, reachable));
  const [choice, setChoice] = useState<"yes" | "no">("yes");
  return (
    <Form
      action={allReachable ? "Save" : "Confirm"}
      busyAction="Saving…"
      onCancel={close}
      submit={async () => {
        const reachable = allReachable ? choice === "yes" : true;
        await set(reachable);
        done(reachable ? `Confirmed that all devices in ${cidr} can reach each other.` : `Took back that all devices in ${cidr} can reach each other.`);
        close();
      }}
    >
      <p>This holds for 90 days.</p>
      {allReachable && (
        <Choice
          label="Reachability"
          name="choice"
          value={choice}
          onChange={(next) => setChoice(next as "yes" | "no")}
          options={[
            { value: "yes", label: "All devices here can reach each other" },
            { value: "no", label: "Take that back" },
          ]}
        />
      )}
    </Form>
  );
}

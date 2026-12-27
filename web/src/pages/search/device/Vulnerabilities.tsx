import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useRef, useState, type ReactNode } from "react";
import { useLocation } from "react-router";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { Choice, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { useKeptItems, useKeptOptions } from "../../../parts/Kept";
import { usePanels, type Action } from "../../../parts/Panels";
import { Part } from "../../../parts/Section";
import { FactList } from "../../../parts/Table";
import { counted, list } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { vulnerabilitiesQuery, vulnerabilityDataQuery } from "../data/queries";
import type { NewSuppression, Suppression, SuppressionReason, Vulnerability, VulnerableService } from "../data/vulnerabilities";
import { Ago, At } from "../parts/Ago";
import { Pivot } from "../parts/Pivot";
import { hasData, Sources } from "../parts/Sources";
import { bySoftware, caveatsOfAll, titleOf, type Software } from "./bySoftware";
import { NotKnownYet } from "./NotKnownYet";
import { LineWithout, VulnerabilityTable } from "./VulnerabilityTable";
import { WhatToUpdate } from "./WhatToUpdate";
import "./vulnerabilities.css";

/** Does something about a suppression, and says so at the top. */
export const Change = createContext<(change: Promise<void>, done: string) => Promise<void>>(async () => {});

/**
 * Which known vulnerabilities the versions of the device's services have, and why. differing says that it's a stack whose units run different
 * versions: then nobody knows what the stack runs, and that mustn't look as if it had none.
 */
export function Vulnerabilities({ id, differing = false }: { id: string; differing?: boolean }) {
  const api = useSearchApi();
  const queries = useQueryClient();
  const { data, error, refetch } = useQuery(vulnerabilitiesQuery(api, id));
  const about = useQuery(vulnerabilityDataQuery(api));
  const edits = mayEdit(useSession().session);
  const asked = useAsked();
  const [done, setDone] = useState("");
  const status = useRef<HTMLParagraphElement>(null);

  async function change(call: Promise<void>, message: string) {
    await call;
    await queries.invalidateQueries({ queryKey: ["vulnerabilities", id] }); // also what nobody can tell
    for (const key of ["search", "count", "document"]) void queries.invalidateQueries({ queryKey: [key] });
    setDone(message);
    // The entry has moved to another list, and the button that had the focus with it.
    setTimeout(() => {
      if (document.activeElement === document.body) status.current?.focus();
    });
  }

  const failure = error ?? about.error;
  if (!data || !about.data) {
    if (failure) return <ErrorNotice error={failure} onRetry={() => void Promise.all([refetch(), about.refetch()])} />;
    return <p role="status">Loading the vulnerabilities…</p>;
  }
  if (!hasData(about.data)) {
    return (
      <Notice title="There's nothing to compare it with yet">
        <p>
          <code>setup.sh --vulnerabilities</code> fetches the known vulnerabilities from the internet.
        </p>
      </Notice>
    );
  }
  const { likely, possible, hidden } = sort(data.found);
  const updates = data.updates ?? [];
  const without = data.suppressions.filter((s) => !data.found.some((v) => v.id === s.vulnerability));
  const suppressionsOf = (v: Vulnerability) => data.suppressions.filter((s) => s.vulnerability === v.id);
  const details = (v: Vulnerability, said?: string[]) => <Details vulnerability={v} deviceId={id} suppressions={suppressionsOf(v)} said={said} />;
  const maybe = <Groups groups={bySoftware(possible, isOpen)} counts={isOpen} details={details} />;
  return (
    <Change value={change}>
      <div className="vulnerabilities">
        <p ref={status} className="section__done" role="status" tabIndex={-1}>
          <Untrusted text={done} />
        </p>
        {differing && <p className="device__about">The units of this stack run different versions, so what they run isn't compared.</p>}
        {likely.length + possible.length === 0 && (
          <p className="device__about">
            None of its services gives a version that's known to be vulnerable{hidden.length > 0 && ", apart from those below"}.
          </p>
        )}
        {updates.map(
          (u) =>
            u.vulnerabilities === 0 &&
            u.oldestCounted && (
              <p key={`${u.product} ${u.version}`} className="device__about">
                It runs <Untrusted text={`${u.product} ${u.version}`} /> and the maker only looks at versions from <Untrusted text={u.oldestCounted} /> on.
              </p>
            ),
        )}
        {likely.length > 0 && (
          <Part title={`Likely (${likely.length.toLocaleString("en")})`}>
            <Groups groups={bySoftware(likely, isLikely, updates.filter((u) => u.vulnerabilities > 0))} counts={isLikely} details={details} />
          </Part>
        )}
        {possible.length > 0 && (
          <Part title={`Possible (${possible.length.toLocaleString("en")})`}>
            {likely.length === 0 ? (
              maybe
            ) : (
              <details className="more" open={possible.some((v) => v.id === asked)}>
                <summary>{possible.length === 1 ? "Show it" : `Show all ${possible.length.toLocaleString("en")}`}</summary>
                {maybe}
              </details>
            )}
          </Part>
        )}
        <NotKnownYet deviceId={id} />
        {hidden.length + without.length > 0 && (
          <Part title={`Suppressed (${(hidden.length + without.length).toLocaleString("en")})`}>
            <VulnerabilityTable
              label="Suppressed"
              vulnerabilities={hidden}
              asked={asked}
              last={{ name: "Why", of: (v) => suppressionsOf(v).map((s) => <p key={s.id}><Suppressed suppression={s} /></p>) }}
              open={(v) => details(v)}
            >
              {without.map((s) => (
                <LineWithout key={s.id} id={s.vulnerability} last={<Suppressed suppression={s} />}>
                  <p>No version on the device is known to have it at the moment.</p>
                  {edits && <Again about={s.vulnerability} action={useless(s)} />}
                </LineWithout>
              ))}
            </VulnerabilityTable>
          </Part>
        )}
        <Sources data={about.data} />
      </div>
    </Change>
  );

  function useless(s: Suppression): Action {
    return { name: "Stop suppressing", run: () => change(api.unsuppress(s.id), `${s.vulnerability} isn't suppressed any more.`) };
  }
}

/** Counts one again that somebody has suppressed. */
function Again({ about, action }: { about: string; action: Action }) {
  const { buttons, panel } = usePanels([action], about);
  return (
    <>
      <div className="opened__do">{buttons}</div>
      {panel}
    </>
  );
}

/** Those that count, those that might, and those that somebody has suppressed on every port. */
function sort(found: Vulnerability[]) {
  const counts = found.map((v) => ({ v, open: v.matches.filter((m) => !m.suppressedBy) }));
  return {
    likely: counts.filter(({ open }) => open.some((m) => m.likely)).map(({ v }) => v),
    possible: counts.filter(({ open }) => open.length > 0 && !open.some((m) => m.likely)).map(({ v }) => v),
    hidden: counts.filter(({ open }) => open.length === 0).map(({ v }) => v),
  };
}

/** How many of a device's vulnerabilities nobody has suppressed. */
export const openCount = (found: Vulnerability[]): number => found.filter((v) => v.matches.some((m) => !m.suppressedBy)).length;

/** One that's in the list now, and not on every port suppressed. */
const isOpen = (m: VulnerableService) => !m.suppressedBy;
const isLikely = (m: VulnerableService) => isOpen(m) && m.likely;

/** The one that a link leads to, such as from a search for it. */
function useAsked(): string | undefined {
  const { hash } = useLocation();
  try {
    return decodeURIComponent(hash.slice(1)) || undefined;
  } catch {
    return undefined;
  }
}

interface GroupsProps {
  groups: Software[];
  /** The services because of which they're here. */
  counts(match: VulnerableService): boolean;
  /** What a line opens to. said has what the head says about all of them. */
  details(vulnerability: Vulnerability, said: string[]): ReactNode;
}

/** A head and a table for each piece of software. */
function Groups({ groups, counts, details }: GroupsProps) {
  const asked = useAsked();
  const first = groups.find((g) => g.vulnerabilities.some(({ id }) => id === asked));
  return useKeptItems(
    groups.map((g) => {
      const said = caveatsOfAll(g.vulnerabilities, counts);
      const unnamed = (g.update?.vulnerabilities ?? 0) - g.vulnerabilities.length;
      return (
        <section className="software" key={`${g.parts?.join() ?? `${g.product} ${g.version}`} ${g.ports.join()}`}>
          <WhatToUpdate software={g} caveats={said} />
          {g.vulnerabilities.length > 0 && (
            <VulnerabilityTable label={titleOf(g)} vulnerabilities={g.vulnerabilities} asked={g === first ? asked : undefined} unnamed={unnamed} open={(v) => details(v, said)} />
          )}
        </section>
      );
    }),
  );
}

interface DetailsProps {
  vulnerability: Vulnerability;
  deviceId: string;
  suppressions: Suppression[];
  said?: string[];
}

/** What it is, why it's listed, and what can be done about it here. */
function Details({ vulnerability: v, deviceId, suppressions, said }: DetailsProps) {
  const api = useSearchApi();
  const change = useContext(Change);
  const edits = mayEdit(useSession().session);
  const open = v.matches.filter(isOpen);
  const actions: Action[] = [
    ...(open.length === 0
      ? []
      : [
          {
            name: "Suppress",
            panel: (close: () => void) => (
              <Suppress
                ports={v.openPorts ?? portsOf(open)}
                close={close}
                save={(settings) => change(api.suppress({ ...settings, deviceId, vulnerability: v.id }), `${v.id} is suppressed.`)}
              />
            ),
          },
        ]),
    ...suppressions.map((s) => ({
      name: suppressions.length > 1 && s.port ? `Stop suppressing on port ${s.port}` : "Stop suppressing",
      run: () => change(api.unsuppress(s.id), `${v.id} isn't suppressed any more.`),
    })),
  ];
  const { buttons, panel } = usePanels(edits ? actions : [], v.id);
  return (
    <>
      <p className="opened__text">
        <Untrusted text={v.description} />
        {v.needs && ` ${v.needs}`}
      </p>
      <Why vulnerability={v} said={said} suppressions={open.length > 0 ? suppressions : []} />
      {actions.length > 0 && edits && <div className="opened__do">{buttons}</div>}
      {panel}
    </>
  );
}

const portsOf = (services: VulnerableService[]) => [...new Set(services.filter((s) => !s.system).map((s) => s.port))].sort((a, b) => a - b);

/** Who has heard which system it is. Whatever isn't in here needs no word. */
const told = new Map([
  ["snmp", ", as it says over SNMP"],
  ["units", ", as it says over SNMP"],
  ["neighbor", ", as it says to the switch that it's plugged into"],
]);

const onlyOnSome = "It only matters on some systems, and it isn't known whether this is one.";
const against = (m: VulnerableService) => [...m.caveats, ...(m.platformUnknown ? [onlyOnSome] : [])];

/** What was compared, for whoever doubts it. What holds for all of its services is there once. */
function Why({ vulnerability: v, said = [], suppressions }: { vulnerability: Vulnerability; said?: string[]; suppressions: Suppression[] }) {
  const software = (m: VulnerableService) => `${m.product} ${m.version}`.trim();
  const several = new Set(v.matches.map(software)).size > 1;
  const all = [...new Set(v.matches.flatMap(against))].filter((caveat) => !said.includes(caveat));
  const everywhere = all.filter((caveat) => v.matches.every((m) => against(m).includes(caveat)));
  const notices = new Map(v.matches.flatMap((m) => (m.notice ? [[m.notice.url, m.notice] as const] : [])));
  /** Which versions have it, and who says so. They often agree. */
  const versions = new Map<string, Set<string>>();
  const says = (who: string, which: string) => which && versions.set(which, (versions.get(which) ?? new Set()).add(who));
  for (const { by, versions: which } of notices.values()) says(by, which);
  for (const m of v.matches) says("the NVD", m.nvdVersions.join("; "));
  for (const m of v.matches) says("the vendor", m.vendorVersions.join("; "));
  const facts: [string, ReactNode][] = [
    [
      "Found on",
      <>
        {v.matches.map((m) => (
          <p key={m.system ? "system" : `${m.ip} ${m.port} ${m.transport} ${software(m)}`}>
            <Place match={m} software={several ? software(m) : ""} />
            {against(m).filter((caveat) => all.includes(caveat) && !everywhere.includes(caveat)).map((caveat) => (
              <span className="quiet" key={caveat}>
                {" "}
                <Untrusted text={caveat} />
              </span>
            ))}
          </p>
        ))}
        {v.more && <p>{counted(v.more.matches, "more service")}</p>}
      </>,
    ],
  ];
  const lines = (texts: string[]) => texts.map((text) => <p key={text}><Untrusted text={text} /></p>);
  if (versions.size > 0) facts.push(["Vulnerable versions", lines([...versions].map(([which, who]) => `${which}, ${who.size > 1 ? "say" : "says"} ${list([...who])}`))]);
  if (everywhere.length > 0) facts.push(["What speaks against it", lines(everywhere)]);
  if (v.exploited?.action) facts.push(["What CISA says", <Untrusted key="cisa" text={v.exploited.action} />]);
  if (suppressions.length > 0) facts.push(["Suppressed", suppressions.map((s) => <p key={s.id}><Suppressed suppression={s} /></p>)]);
  facts.push([
    "More about it",
    <>
      {[...notices.values()].filter(({ url }) => /^https:\/\//.test(url)).map(({ by, url }) => (
        <p key={url}>
          <a href={url} target="_blank" rel="noreferrer">
            <Untrusted text={by} />
            's notice
          </a>
        </p>
      ))}
      <AtTheNVD id={v.id} published={v.published} />
      <p>
        <Pivot filter="vuln" value={v.id} label="Every device that has it" />
      </p>
    </>,
  ]);
  return <FactList facts={facts} />;
}

function Place({ match: m, software }: { match: VulnerableService; software: string }) {
  const its = software && <Untrusted text={`${software}, `} />;
  if (m.system) return <>{its}{its ? "the" : "The"} device itself{told.get(m.system)}</>;
  return (
    <>
      {its}
      {its ? "port" : "Port"} {m.port}/{m.transport}
      {m.ip && (
        <>
          {" at "}
          <Pivot filter="ip" value={m.ip} />
        </>
      )}
      {m.evidence && (
        <>
          {", "}
          <code>
            <Untrusted text={m.evidence} />
          </code>
        </>
      )}
    </>
  );
}

/** Where to read more about it. */
export function AtTheNVD({ id, published }: Pick<Vulnerability, "id" | "published">) {
  if (!/^CVE-\d{4}-\d{4,19}$/.test(id)) return null;
  return (
    <p>
      <a href={`https://nvd.nist.gov/vuln/detail/${id}`} target="_blank" rel="noreferrer">
        What the NVD says about it
      </a>
      {published && (
        <>
          , published <Ago date={published} />
        </>
      )}
    </p>
  );
}

const reasons: Record<SuppressionReason, string> = { accepted: "Accepted", false_positive: "Marked as wrong" };

function Suppressed({ suppression: { reason, by, since, port, expires, note } }: { suppression: Suppression }) {
  return (
    <>
      {reasons[reason]} by <Untrusted text={by.name || "somebody"} /> <Ago date={since} />
      {port !== undefined && ` on port ${port}`}
      {expires && (
        <>
          , until <At date={expires} />
        </>
      )}
      {note && (
        <>
          : <Untrusted text={note} />
        </>
      )}
    </>
  );
}

/** days is how long it's for unless somebody chooses something else. 0: until somebody changes it. */
export function Suppress({ ports: current, days: usual = 0, close, save }: { ports: number[]; days?: 0 | 90; close: () => void; save(settings: Omit<NewSuppression, "deviceId" | "vulnerability">): Promise<void> }) {
  const ports = useKeptOptions(current.map((port) => ({ id: String(port), port })));
  const [reason, setReason] = useState("accepted");
  return (
    <Form
      action="Suppress it"
      busyAction="Suppressing…"
      onCancel={close}
      submit={async (field) => {
        const days = Number(field("days"));
        await save({
          reason: reason === "accepted" ? "accepted" : "false_positive",
          port: Number(field("port")) || undefined,
          note: field("note").trim(),
          expires: days > 0 ? new Date(Date.now() + days * 86_400_000) : undefined,
        });
        close(); // it's still there if it's only suppressed on one of its ports
      }}
    >
      <Choice
        label="Why"
        name="reason"
        value={reason}
        onChange={setReason}
        options={[
          { value: "accepted", label: "It's accepted", hint: "The device has it, and that's all right." },
          { value: "false_positive", label: "It's wrong", hint: "The device doesn't have it, whatever the version says." },
        ]}
      />
      <div className="form__pair">
        {ports.length > 0 && (
          <SelectField label="Where" name="port">
            <option value={0}>On every port</option>
            {ports.map(({ port }) => (
              <option key={port} value={port}>
                Only on port {port}
              </option>
            ))}
          </SelectField>
        )}
        <SelectField label="For how long" name="days" defaultValue={usual}>
          <option value={0}>Until somebody changes it</option>
          <option value={30}>30 days</option>
          <option value={90}>90 days</option>
          <option value={365}>A year</option>
        </SelectField>
      </div>
      <TextField label="Note" name="note" maxLength={1000} />
    </Form>
  );
}

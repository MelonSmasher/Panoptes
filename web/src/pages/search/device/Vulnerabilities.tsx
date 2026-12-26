import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { useLocation } from "react-router";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { utcDayWords } from "../../../parts/dates";
import { Choice, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { useKeptOptions } from "../../../parts/Kept";
import type { Action } from "../../../parts/Panels";
import { Entries, Entry, Part } from "../../../parts/Section";
import { capital } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { vulnerabilitiesQuery, vulnerabilityDataQuery } from "../data/queries";
import type { NewSuppression, Suppression, SuppressionReason, Vulnerability, VulnerableService } from "../data/vulnerabilities";
import { Ago, At } from "../parts/Ago";
import { Pivot } from "../parts/Pivot";
import { hasData, Sources } from "../parts/Sources";
import { NotKnownYet } from "./NotKnownYet";
import { WhatToUpdate } from "./WhatToUpdate";
import "./vulnerabilities.css";

/** How many of a list are there from the start. Old software can have hundreds. */
export const shown = 25;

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
  const props = { deviceId: id, suppressions: data.suppressions };
  return (
    <Change value={change}>
      <div className="vulnerabilities">
        <p ref={status} className="section__done" role="status" tabIndex={-1}>
          <Untrusted text={done} />
        </p>
        {differing && <p className="device__about">The units of this stack run different versions, so what they run isn't compared.</p>}
        {likely.length + possible.length === 0 ? (
          <p className="device__about">
            None of its services gives a version that's known to be vulnerable{hidden.length > 0 && ", apart from those below"}.
          </p>
        ) : (
          <p className="device__about">These go by the versions that the device gives.</p>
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
        <WhatToUpdate updates={updates.filter((u) => u.vulnerabilities > 0)} />
        {likely.length > 0 && <List title="Likely" vulnerabilities={likely} {...props} />}
        {possible.length > 0 && (
          <List
            title="Possible"
            intro="These are less certain, because something speaks against them."
            vulnerabilities={possible}
            {...props}
          />
        )}
        <NotKnownYet deviceId={id} />
        {hidden.length + without.length > 0 && (
          <List title="Suppressed" vulnerabilities={hidden} {...props}>
            {without.map((s) => (
              <Entry key={s.id} name={s.vulnerability} actions={edits ? [useless(s)] : []} past>
                <Suppressed suppression={s} />
                <p className="entry__aside">No version on the device is known to have it at the moment.</p>
              </Entry>
            ))}
          </List>
        )}
        <Sources data={about.data} />
      </div>
    </Change>
  );

  function useless(s: Suppression): Action {
    return { name: "Stop suppressing", run: () => change(api.unsuppress(s.id), `${s.vulnerability} isn't suppressed any more.`) };
  }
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

interface ListProps {
  title: string;
  intro?: string;
  vulnerabilities: Vulnerability[];
  deviceId: string;
  suppressions: Suppression[];
  children?: ReactNode;
}

function List({ title, intro, vulnerabilities, deviceId, suppressions, children }: ListProps) {
  const [all, setAll] = useState(false);
  const isAsked = useAsked();
  const some = all ? vulnerabilities : vulnerabilities.filter((v, i) => i < shown || isAsked(v));
  return (
    <Part title={`${title} (${vulnerabilities.length + (Array.isArray(children) ? children.length : 0)})`} intro={intro}>
      <Entries>
        {some.map((v) => (
          <One key={v.id} vulnerability={v} deviceId={deviceId} suppressions={suppressions.filter((s) => s.vulnerability === v.id)} />
        ))}
        {(all || vulnerabilities.length <= shown) && children}
      </Entries>
      {some.length < vulnerabilities.length && (
        <button className="button button--quiet vulnerabilities__more" type="button" onClick={() => setAll(true)}>
          Show the other {(vulnerabilities.length - some.length).toLocaleString("en")}
        </button>
      )}
    </Part>
  );
}

const percent = new Intl.NumberFormat("en", { style: "percent", maximumFractionDigits: 0 });
const chance = (p: number) => (p > 0 && p < 0.01 ? "Less than 1%" : p > 0.99 && p < 1 ? "More than 99%" : percent.format(p));

/** Whether it's the one that a link leads to, such as from a search for it. */
function useAsked(): (v: Vulnerability) => boolean {
  const { hash } = useLocation();
  return ({ id }) => hash === `#${encodeURIComponent(id)}`;
}

function One({ vulnerability: v, deviceId, suppressions }: { vulnerability: Vulnerability; deviceId: string; suppressions: Suppression[] }) {
  const asked = useAsked()(v);
  const place = useRef<HTMLParagraphElement>(null);
  // The list wasn't there yet when the browser looked for it.
  useEffect(() => {
    if (!asked) return;
    place.current?.closest("li")?.scrollIntoView?.({ block: "center" });
    place.current?.focus({ preventScroll: true });
  }, [asked]);
  const api = useSearchApi();
  const change = useContext(Change);
  const edits = mayEdit(useSession().session);
  const open = v.matches.filter((m) => !m.suppressedBy);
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
  return (
    <Entry name={v.id} title={<Pivot filter="vuln" value={v.id} />} actions={edits ? actions : []} past={open.length === 0}>
      {asked && (
        <p ref={place} className="vulnerabilities__asked" tabIndex={-1}>
          This is the one that you came for.
        </p>
      )}
      <HowBad vulnerability={v} />
      <Where services={v.matches} more={v.more?.matches} />
      {suppressions.map((s) => (
        <Suppressed key={s.id} suppression={s} />
      ))}
      <p className="vulnerabilities__description">
        <Untrusted text={v.description} />
      </p>
      <details className="more">
        <summary>Why it's listed</summary>
        <div className="stack">
          {v.matches.map((m) => (
            <Reason key={m.system ? "system" : `${m.ip} ${m.port} ${m.transport}`} match={m} />
          ))}
          {v.exploited?.action && (
            <p>
              CISA says: <Untrusted text={v.exploited.action} />
            </p>
          )}
          <AtTheNVD id={v.id} published={v.published} />
        </div>
      </details>
    </Entry>
  );
}

/** How bad it is, and whether attackers use it. */
export function HowBad({ vulnerability: v }: { vulnerability: Pick<Vulnerability, "severity" | "score" | "epss" | "exploited" | "needs"> }) {
  return (
    <>
      <p>
        {v.severity === "unknown" ? "Not rated yet" : <strong>{capital(v.severity)}</strong>}
        {v.score !== undefined && `, ${v.score.toFixed(1)} of 10`}.
        {v.epss !== undefined && ` ${chance(v.epss)} likely to be exploited within 30 days.`}
        {v.needs && ` ${v.needs}`}
      </p>
      {v.exploited && (
        <p className="entry__alarm">
          Known to be exploited elsewhere{v.exploited.since && ` since ${dateOf(v.exploited.since)}`}
          {v.exploited.ransomware && ", also for ransomware"}.
        </p>
      )}
    </>
  );
}

/** A date from the server, such as 2026-12-18. */
function dateOf(text: string): string {
  const date = new Date(text);
  return Number.isNaN(date.getTime()) ? text : utcDayWords(date);
}

const portsOf = (services: VulnerableService[]) => [...new Set(services.filter((s) => !s.system).map((s) => s.port))].sort((a, b) => a - b);

/** The software that has it, with its ports. What the device runs itself comes first, and has none. */
function Where({ services, more = 0 }: { services: VulnerableService[]; more?: number }) {
  const itself = services.find((s) => s.system);
  const bySoftware = Map.groupBy(services.filter((s) => !s.system), (s) => `${s.product} ${s.version}`.trim());
  return (
    <p>
      {itself && (
        <>
          <Untrusted text={`${itself.product} ${itself.version}`} />, which the device runs itself
        </>
      )}
      {[...bySoftware].map(([software, on], i) => (
        <span key={software}>
          {(i > 0 || itself) && ", and "}
          <Untrusted text={software || "Something"} /> on {portsOf(on).length > 1 ? "ports" : "port"}{" "}
          {portsOf(on).map((port, j, all) => (
            <span key={port}>
              {j > 0 && (j === all.length - 1 ? " and " : ", ")}
              <Pivot filter="port" value={String(port)} />
            </span>
          ))}
        </span>
      ))}
      {more > 0 && `, and ${more.toLocaleString("en")} more ${more === 1 ? "service" : "services"}`}
    </p>
  );
}

/** What was compared, for whoever doubts it. */
function Reason({ match: m }: { match: VulnerableService }) {
  return (
    <div>
      {m.system ? (
        <p>
          The device runs <Untrusted text={`${m.product} ${m.version}`} />
          {told.get(m.system)}.
        </p>
      ) : (
        <Place match={m} />
      )}
      {m.notice?.versions && (
        <p>
          <Untrusted text={m.notice.by} /> says so: vulnerable <Untrusted text={m.notice.versions} />.
        </p>
      )}
      {m.notice && /^https:\/\//.test(m.notice.url) && (
        <p>
          <a href={m.notice.url} target="_blank" rel="noreferrer">
            <Untrusted text={m.notice.by} />
            's notice
          </a>
        </p>
      )}
      <Versions says="the NVD" versions={m.nvdVersions} />
      <Versions says="the vendor" versions={m.vendorVersions} />
      {m.caveats.map((caveat) => (
        <p className="entry__aside" key={caveat}>
          <Untrusted text={caveat} />
        </p>
      ))}
      {m.platformUnknown && <p className="entry__aside">It only matters on some systems, and it isn't known whether this is one.</p>}
    </div>
  );
}

/** Who has heard which system it is. Whatever isn't in here needs no word. */
const told = new Map([
  ["snmp", ". It says so over SNMP"],
  ["units", ". It says so over SNMP"],
  ["neighbor", ". It says so to the switch that it's plugged into"],
]);

function Place({ match: m }: { match: VulnerableService }) {
  return (
      <p>
        On port {m.port}/{m.transport}
        {m.ip && (
          <>
            {" at "}
            <Pivot filter="ip" value={m.ip} />
          </>
        )}
        {m.evidence && (
          <>
            , it says{" "}
            <code>
              <Untrusted text={m.evidence} />
            </code>
          </>
        )}
      </p>
  );
}

function Versions({ says, versions }: { says: string; versions: string[] }) {
  if (versions.length === 0) return null;
  return (
    <p className="entry__aside">
      Vulnerable according to {says}: <Untrusted text={versions.join("; ")} />
    </p>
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
    <p className="entry__aside">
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
    </p>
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

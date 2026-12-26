import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { useLocation } from "react-router";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { utcDayWords } from "../../../parts/dates";
import { Choice, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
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

/** Which known vulnerabilities the versions of the device's services have, and why. */
export function Vulnerabilities({ id }: { id: string }) {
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
          Panoptes can look up which known vulnerabilities a device's software has. The data for that comes from the internet, so it's only
          fetched once whoever runs this installation turns that on: <code>setup.sh --vulnerabilities</code>. After that, the first load
          takes a while.
        </p>
      </Notice>
    );
  }
  const { likely, possible, hidden } = sort(data.found);
  const without = data.suppressions.filter((s) => !data.found.some((v) => v.id === s.vulnerability));
  const props = { deviceId: id, suppressions: data.suppressions };
  return (
    <Change value={change}>
      <div className="vulnerabilities">
        <p ref={status} className="section__done" role="status" tabIndex={-1}>
          <Untrusted text={done} />
        </p>
        {likely.length + possible.length === 0 ? (
          <p className="device__about">
            None of its services gives a version that's known to be vulnerable{hidden.length > 0 && ", apart from those below"}. A service that
            doesn't say its version can't be compared.
          </p>
        ) : (
          <p className="device__about">These go by the versions that its services give. Nobody has tested them.</p>
        )}
        <WhatToUpdate updates={data.updates ?? []} />
        {likely.length > 0 && <List title="Likely" vulnerabilities={likely} {...props} />}
        {possible.length > 0 && (
          <List
            title="Possible"
            intro="These are less certain. A proxy may pass on an answer from another machine. Panoptes can still warn you if attackers exploit that vulnerability elsewhere."
            vulnerabilities={possible}
            {...props}
          />
        )}
        <NotKnownYet deviceId={id} />
        {hidden.length + without.length > 0 && (
          <List title="Suppressed" intro="No search finds the device by these, and they cause no alerts." vulnerabilities={hidden} {...props}>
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
            <Reason key={`${m.ip} ${m.port} ${m.transport}`} match={m} />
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
export function HowBad({ vulnerability: v }: { vulnerability: Pick<Vulnerability, "severity" | "score" | "epss" | "exploited"> }) {
  return (
    <>
      <p>
        {v.severity === "unknown" ? "Not rated yet" : <strong>{capital(v.severity)}</strong>}
        {v.score !== undefined && `, ${v.score.toFixed(1)} of 10`}.
        {v.epss !== undefined && ` ${chance(v.epss)} likely to be exploited within 30 days.`}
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

const portsOf = (services: VulnerableService[]) => [...new Set(services.map((s) => s.port))].sort((a, b) => a - b);

/** The software that has it, with its ports. */
function Where({ services, more = 0 }: { services: VulnerableService[]; more?: number }) {
  const bySoftware = Map.groupBy(services, (s) => `${s.product} ${s.version}`.trim());
  return (
    <p>
      {[...bySoftware].map(([software, on], i) => (
        <span key={software}>
          {i > 0 && ", and "}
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
export function Suppress({ ports, days: usual = 0, close, save }: { ports: number[]; days?: 0 | 90; close: () => void; save(settings: Omit<NewSuppression, "deviceId" | "vulnerability">): Promise<void> }) {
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
        <SelectField label="Where" name="port">
          <option value={0}>On every port</option>
          {ports.map((port) => (
            <option key={port} value={port}>
              Only on port {port}
            </option>
          ))}
        </SelectField>
        <SelectField label="For how long" name="days" defaultValue={usual}>
          <option value={0}>Until somebody changes it</option>
          <option value={30}>30 days</option>
          <option value={90}>90 days</option>
          <option value={365}>A year</option>
        </SelectField>
      </div>
      <TextField label="Note" name="note" maxLength={1000} hint="For whoever wonders about it later. You can leave it empty." />
    </Form>
  );
}

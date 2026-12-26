import type { ReactNode } from "react";
import { Link } from "react-router";
import { called } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { At } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { protocolName } from "../../search/parts/protocols";
import type { EventDetail, ServicePlace } from "../data/types";
import { Device, type Said } from "./said";
import { typeName } from "./typeNames";

type Of<Kind extends EventDetail["kind"]> = Extract<EventDetail, { kind: Kind }>;

const speaks = (protocol: string) => <Pivot filter="protocol" value={protocol} label={protocolName(protocol)} />;

/** What happened to a service, as something that its device did. */
export function serviceSentence(type: string, { place }: Of<"service">): ReactNode {
  const where = (
    <>
      <Port at={place} /> at <Pivot filter="ip" value={place.ip} />
    </>
  );
  switch (type) {
    case "service.opened":
      return <>Opened {where}</>;
    case "service.closed":
      return place.silent ? <>Stopped answering on {where}, maybe filtered</> : <>Closed {where}</>;
    case "service.uncommon":
      return (
        <>
          Answers on {where}, which isn't a common one{place.protocol && <> for {speaks(place.protocol)}</>}
        </>
      );
    case "service.database_open":
      return (
        <>
          {!place.passedOn && "Its "}{place.protocol ? speaks(place.protocol) : place.passedOn ? "A database" : "database"} on {where} answers without a password
          {place.passedOn && ". Passed on by this proxy. The database may run on another machine."}
        </>
      );
    default:
      return (
        <>
          {typeName(type)}: {where}
        </>
      );
  }
}

export function certChanged({ place, from, to, expires }: Of<"cert_changed">): ReactNode {
  return (
    <>
      Its certificate on <Port at={place} /> was replaced
      {from !== to && (
        <>
          . {from && <>It was for <Name value={from} /></>}
          {from && to && ", and is "}
          {to && <>{!from && "It's "}for <Name value={to} /> now</>}
        </>
      )}
      <Until date={expires} />
    </>
  );
}

export function certExpiring({ place, name, expires }: Of<"cert_expiring">): ReactNode {
  return (
    <>
      Its certificate{name && <> for <Name value={name} /></>} on <Port at={place} /> expires soon
      <Until date={expires} />
    </>
  );
}

/** The old key leads to wherever it's now, if it only moved. */
export function hostkeyChanged({ place, from, to }: Of<"hostkey_changed">): ReactNode {
  return (
    <>
      Its SSH host key on <Port at={place} /> changed from <Pivot filter="ssh.fingerprint" value={from} /> to <Pivot filter="ssh.fingerprint" value={to} />
    </>
  );
}

export function ruleMatched({ rule, matches, total }: Of<"rule_matched">): Said {
  const more = total - matches.length;
  const [first] = matches;
  const when = (date: Date) => date.toISOString().slice(0, 16).replace("T", " ") + " UTC";
  const readingOf = (reading: (typeof matches)[number]["reading"]) => reading && (
    <>
      {", "}<Untrusted text={reading.label} /> · <Untrusted text={reading.value} /> at {when(reading.observed)}
      {reading.restored && `, power back at ${when(reading.restored)}`}
    </>
  );
  const on = (service: Pick<ServicePlace, "port" | "transport"> | undefined) => service && <> on <Port at={service} /></>;
  const name = (
    <Link to="/monitor/rules">
      <Untrusted text={called(rule, "rule")} />
    </Link>
  );
  if (first && total === 1) {
    return {
      who: <Device of={first.device} />,
      what: (
        <>
          Matches the rule {name}
          {on(first.service)}{readingOf(first.reading)}
        </>
      ),
    };
  }
  return {
    who: `${total.toLocaleString("en")} devices`,
    what: (
      <>
        Match the rule {name}
        {matches.map(({ device, ip, service, reading }, i) => (
          <span key={`${device.id} ${ip} ${service?.port} ${service?.transport} ${i}`}>
            {i === 0 ? ": " : more === 0 && i === matches.length - 1 ? " and " : ", "}
            <Device of={device} />
            {on(service)}{readingOf(reading)}
          </span>
        ))}
        {more > 0 && ` and ${more.toLocaleString("en")} more`}
      </>
    ),
  };
}

function Port({ at: { port, transport } }: { at: Pick<ServicePlace, "port" | "transport"> }) {
  return (
    <>
      port <Pivot filter="port" value={String(port)} />/{transport}
    </>
  );
}

const Name = ({ value }: { value: string }) => <Pivot filter="ssl.cert.subject.cn" value={value} />;

const Until = ({ date }: { date?: Date }) => date && <>. It's good until <At date={date} /></>;

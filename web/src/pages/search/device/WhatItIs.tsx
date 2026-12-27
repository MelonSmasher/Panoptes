import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { capital, list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { scansQuery } from "../data/queries";
import type { Device, Fact, System } from "../data/types";
import { Ago } from "../parts/Ago";
import { isMaker } from "../parts/makers";
import { lineOf } from "../parts/line";
import { Logo } from "../parts/Logo";
import { Pivot } from "../parts/Pivot";
import { allOf, saidOf } from "../parts/said";
import { Symbol } from "../parts/Symbol";
import { KindOfDevice, Reasons, reasonsOf } from "./KindOfDevice";
import { batteryBackup } from "./single";
import { Maker, PartBy, partsBy, probableMakers, registeredTo } from "./Maker";
import { WorksAs } from "./WorksAs";

/** Who its MAC addresses are registered to, unless that's its maker. It's often who made its network card, so it goes with the address. */
export const cardsOf = ({ macs, facts: { maker } }: Device): string[] => registeredTo(macs).filter((name) => !maker || !isMaker(name, maker.value));

/** Who made it, which model it is, what kind of device, and what it runs. What it says itself is a claim. */
export function WhatItIs({ device }: { device: Device }) {
  const { maker, model, firmware, serial, asset, system } = device.facts;
  const readingSerial = !serial
    ? device.readings?.find((r) => r.object === "prtGeneralTable" && r.label === "Serial number" && r.value && r.value !== "Not reported" && r.value !== "Couldn’t read")
    : undefined;
  const onPorts = [...new Set(device.services.flatMap((s) => s.fields.filter((f) => f.filter === "service.os").map((f) => f.value)))];
  // A system that's called like the product line isn't one that people know. What it's built on is.
  const named = system && !system.product ? system : undefined;
  return (
    <dl className="facts">
      {/* A board is called like the company, and once is enough. */}
      {!(maker && maker.value === model?.value) && (maker || probableMakers(device.macs).length > 0) && (
        <Row name="Made by">
          <Maker macs={device.macs} said={maker} />
        </Row>
      )}
      {!maker && !model && probableMakers(device.macs).length === 0 && partsBy(device.macs).length > 0 && (
        <Row name="Made by">
          <PartBy names={partsBy(device.macs)} />
        </Row>
      )}
      {model && (
        <Row name={model.several.length > 1 ? "Models" : "Model"}>
          <Value of={model} />
        </Row>
      )}
      {/* Whoever calls the maker needs both, and the company's own sticker has the other. */}
      {(serial || readingSerial) && (
        <Row name="Serial number">
          {serial ? <Pivot filter="device.serial" value={serial.value} /> : <Untrusted text={readingSerial!.value} />}
        </Row>
      )}
      {asset && (
        <Row name="Asset ID">
          <Pivot filter="device.asset" value={asset.value} />
        </Row>
      )}
      <Row name="Type">
        <div className="facts__kind">
          <Symbol type={device.kind.type} facts={device.facts} here label={lineOf({ type: device.kind.type, facts: device.facts }, batteryBackup(device))} />
          <Logo of={device.facts} />
          <div>
            <KindOfDevice kind={device.kind} chosen={device.edits.type !== ""} line={saidOf(device.facts).line} virtual={device.facts.virtual} known={batteryBackup(device)} />
          </div>
        </div>
      </Row>
      {device.facts.reverseProxy && (
        <Row name="Works as">
          <WorksAs proxy={device.facts.reverseProxy} />
        </Row>
      )}
      {firmware && (
        <Row name="Firmware">
          <Value of={firmware} />
          {system?.support && !system.version && <Support date={system.support} />}
          {system?.product && <BuiltOn system={system} />}
        </Row>
      )}
      {named && (
        <Row name="System">
          {named.several.length > 0 ? <TwoThings of={named.several} /> : <Value of={named} />}
          {named.version && <Untrusted text={` ${named.version}`} />}
          <BuiltOn system={named} />
          {named.version && named.support && <Support date={named.support} by={named.version.startsWith("Server ") ? "Microsoft" : undefined} />}
        </Row>
      )}
      {!system && !firmware && saysNothing(device) && (
        <Row name="System">
          <Silent id={device.id} />
        </Row>
      )}
      {onPorts.length > 0 && (
        <Row name="On its ports">
          {onPorts.map((name, i) => (
            <span key={name}>
              {i > 0 && ", "}
              <Pivot filter="service.os" value={name} />
            </span>
          ))}
        </Row>
      )}
      {/* The line beside its name has the site, unless it's probably not theirs. */}
      {device.site && device.notOurs && (
        <Row name="Site">
          <Pivot filter="site" value={device.site.name} />
        </Row>
      )}
      <Why device={device} />
    </dl>
  );
}

/** How something is heard that a device says about itself. That it answers ARP, say, doesn't tell what it is. */
const inItsWords = new Set(["dhcp", "dhcpv6", "mdns", "ssdp", "netbios", "lldp", "cdp"]);

/** Whether all that's known is its addresses. */
export function saysNothing({ polled, kind, services, dhcp, macs, bindings, hostnames, facts }: Device): boolean {
  const neighbor = kind.reasons.some(({ because }) => because.some((clue) => clue.startsWith("lldp.") || clue.startsWith("med.")));
  const heard = [...macs, ...bindings, ...hostnames].some(({ reports }) => reports.some(({ method }) => inItsWords.has(method)));
  const known = [facts.maker, facts.model, facts.serial, facts.asset, facts.virtual].some((f) => f && f.from !== "address");
  return !polled && services.length === 0 && dhcp.length === 0 && !heard && !neighbor && !known;
}

/** Why nobody knows its system. That it has no open port is only true if a scan has got through and something answered. */
function Silent({ id }: { id: string }) {
  const { data } = useQuery(scansQuery(useSearchApi(), id));
  const complete = data?.scans.flatMap(({ last }) => (last?.outcome === "complete" ? [last] : [])) ?? [];
  const why = complete.some(({ silent }) => !silent)
    ? "No open port, nothing heard."
    : complete.length > 0
      ? "It doesn't answer, and nothing was heard."
      : data
        ? "Nothing heard, and no complete scan yet."
        : "Nothing heard.";
  return <span className="facts__aside">{why}</span>;
}

function Row({ name, children }: { name: string; children: ReactNode }) {
  return (
    <>
      <dt>{name}</dt>
      <dd>{children}</dd>
    </>
  );
}

/** What it says, or all that the units of a stack say. */
function Value({ of: { value, several, probably } }: { of: Fact }) {
  return (
    <>
      {probably && <span className="facts__plain">Probably </span>}
      <Untrusted text={several.length > 0 ? allOf(several) : value} />
      {several.length > 0 && <span className="facts__aside"> in one stack</span>}
    </>
  );
}

/** Two systems with one address: a virtual machine, a dock that two laptops share, or a computer with another system since last week. */
function TwoThings({ of }: { of: string[] }) {
  return (
    <>
      <Untrusted text={list(of)} />
      <span className="facts__aside">. It shows signs of both</span>
    </>
  );
}

function BuiltOn({ system: { builtOn, builtOnVersion } }: { system: System }) {
  if (!builtOn) return null;
  return (
    <span className="facts__aside">
      , on <Untrusted text={`${builtOn} ${builtOnVersion}`.trim()} />
    </span>
  );
}

/** Whose word all of this is, how old, and what makes the rules think so. It's there once for all of it, for whoever doubts it. */
function Why({ device }: { device: Device }) {
  const { maker, model, firmware, serial, asset, system } = device.facts;
  const names = new Map([[maker, "maker"], [model, "model"], [firmware, "firmware"], [serial, "serial number"], [asset, "asset ID"], [system, "system"]].filter((x): x is [Fact, string] => x[0] !== undefined));
  const facts = [...names.keys()];
  const reasons = [...reasonsOf({ kind: device.kind, virtual: device.facts.virtual }), ...facts.flatMap((f) => f.reasons)];
  // Mostly one rule says all of it.
  const once = [...Map.groupBy(reasons, (r) => `${r.rule} ${r.because.join()} ${r.overruled}`).values()].map((same) => ({ ...same[0]!, type: [...new Set(same.map((r) => r.type))].join(", ") }));
  if (facts.length + once.length === 0) return null;
  return (
    <dd className="facts__said">
      <details>
        <summary>Why</summary>
        {(["person", "directory", "itself", "ports", "address"] as const).map((from) => {
          const those = facts.filter((f) => f.from === from);
          const read = those.flatMap((f) => f.readAt ?? []).toSorted((a, b) => a.getTime() - b.getTime())[0];
          if (those.length === 0) return null;
          const what = `the ${list(those.map((f) => names.get(f)!))}`;
          return (
            <p key={from} className="facts__word">
              {from === "person" ? `Somebody here has said ${what}` : from === "ports" ? `Its open ports show ${what}` : from === "directory" ? `Active Directory shows ${what}` : capital(`${what} ${those.length > 1 ? "are" : "is"} ${from === "itself" ? "what it says itself" : "known by its MAC address"}`)}
              {read && <>, last <Ago date={read} /></>}.
            </p>
          );
        })}
        {once.length > 0 && <Reasons reasons={once} />}
      </details>
    </dd>
  );
}

const monthOf = (date: string) => new Date(date).toLocaleDateString("en", { month: "long", year: "numeric", timeZone: "UTC" });

function Support({ date, by = "endoflife.date" }: { date: NonNullable<System["support"]>; by?: string }) {
  const end = monthOf(date.end);
  let words = `support ${date.ended ? "ended" : "ends"} in ${end}`;
  if (date.allEditions) {
    words = `support has ended for every edition, the last one in ${end}`;
  } else if (date.paidUntil) {
    const paid = monthOf(date.paidUntil);
    words = `regular support ${date.regularEnded ? "ended" : "ends"} in ${end}`;
    words += date.ended ? `, and paid updates for businesses in ${paid}` : `. Paid updates for businesses run until ${paid}`;
  }
  return <div>{date.probable ? `If this is the release, ${words}` : capital(words)}, according to {by}.</div>;
}

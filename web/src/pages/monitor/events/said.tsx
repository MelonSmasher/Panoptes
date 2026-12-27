import { PageChanged } from "../../search/parts/PageChange";
import { SiteChanged } from "../../search/parts/SiteChange";
import { DeviceName } from "../../../parts/DeviceName";
import { Fragment, type ReactNode } from "react";
import { Link } from "react-router";
import { dayWords, utcDayWords } from "../../../parts/dates";
import { PersonLink, personPath } from "../../../parts/PersonLink";
import { Pivots } from "../../../parts/Pivots";
import { unitsSaid } from "../../../parts/portHealth";
import { called, capital, counted, list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { Ago, At } from "../../search/parts/Ago";
import { DhcpServerName } from "../../search/parts/dhcp";
import { kindName } from "../../search/parts/names";
import { Pivot } from "../../search/parts/Pivot";
import { contestOf, gatewayName, type Piece } from "../../search/parts/contest";
import { moved, Port, switchOnPort } from "../../search/parts/ports";
import { WhoseNow } from "../../search/parts/WhoseNow";
import type { EventDetail, Event, EyesDetail, Named, Overrun } from "../data/types";
import { disk } from "./disks";
import { searchTrouble } from "./searches";
import { certChanged, certExpiring, hostkeyChanged, ruleMatched, serviceSentence } from "./services";
import { typeName } from "./typeNames";
import { vulnerabilities } from "./vulnerabilities";

/** What an event says: who it's about, and what they did, which goes on from there. */
export interface Said {
  who?: ReactNode;
  what: ReactNode;
}

export function Device({ of: device }: { of: Named }) {
  return (
    <Link className="events__device" to={`/device/${encodeURIComponent(device.id)}`}>
      <DeviceName text={called(device)} />
    </Link>
  );
}

/** A sentence whose devices are links. */
const Pieces = ({ of }: { of: Piece[] }) => of.map((piece, i) => (typeof piece === "string" ? <Fragment key={i}>{piece}</Fragment> : <Device key={i} of={piece} />));

const editNames: Record<string, string> = {
  reverse_proxy: "whether it works as a reverse proxy",
  name: "its name",
  tags: "its tags",
  notes: "its notes",
  known: "whether it's supposed to be there",
  type: "what kind of device it is",
  ownership: "whose it is",
  person: "who has it",
};

const eyeOf = (eye: Named) => <Pivots filter="eye" of={[eye]} />;
const eyesOf = (eyes: Named[]) => <Pivots filter="eye" of={eyes} />;

export function said({ type, device, site, detail }: Event): Said {
  const who = device && <Device of={device} />;
  switch (detail?.kind) {
    case "ip_changed":
      return {
        who,
        what: detail.from ? (
          <>
            Went from <Pivot filter="ip" value={detail.from} /> to <Pivot filter="ip" value={detail.to} />
          </>
        ) : (
          <>
            Got the address <Pivot filter="ip" value={detail.to} />
          </>
        ),
      };
    case "ip_conflict":
      return { who: <Pivot filter="ip" value={detail.ip} />, what: <Pieces of={contestOf(device, detail)} /> };
    case "gateway": {
      const { ip, gateway, eye, interface: iface, saidBy, pluggedIn } = detail;
      return {
        who: <Pivot filter="ip" value={ip} />,
        what: (
          <>
            Is a virtual gateway that nobody had seen before, {gatewayName(gateway)}. {iface ? <>Heard on <Untrusted text={iface} /> of {eyeOf(eye)}</> : <>Seen by {eyeOf(eye)}</>}
            {saidBy && <>, announced by {device ? <Device of={device} /> : <Pivot filter="mac" value={saidBy} />}</>}
            {pluggedIn && <> on <Port at={pluggedIn} /></>}
          </>
        ),
      };
    }
    case "last_watch":
      return {
        who: eyeOf(detail.eye),
        what: `${{ revoked: "Was shut out", silent: "Hasn't been heard for too long", unassigned: "Lost its ranges there", other: "Is gone for good" }[detail.reason]}, and nothing else watches there${detail.devices > 0 ? `. Nobody looks for ${counted(detail.devices, "device")} any more` : ""}`,
      };
    case "disagreement": {
      const { eyes, addresses, names, ip, devices } = detail;
      const about = list([addresses > 0 && counted(addresses, "address", "addresses"), names > 0 && `the ${names === 1 ? "name" : "names"} of ${counted(names, "device")}`].filter((s) => s !== false));
      return {
        who: eyesOf(eyes),
        what: (
          <>
            Contradict each other about {about}
            {devices.length > 0 && <>, such as {ip && <><Pivot filter="ip" value={ip} />, where they see </>}<Pieces of={devices.flatMap((d, i) => (i === 0 ? [d] : [" and ", d]))} /></>}
          </>
        ),
      };
    }
    case "claimed_host":
      return {
        who,
        what: (
          <>
            Says that the MAC address of <Device of={detail.device} /> is its own, <Pivot filter="mac" value={detail.mac} />{detail.interface && <> on <Untrusted text={detail.interface} /></>}
            {detail.pluggedIn && <>. That device is on <Port at={detail.pluggedIn} /></>}
          </>
        ),
      };
    case "hostname_changed":
      return {
        who,
        what: detail.to ? (
          <>
            Changed its name from <Untrusted text={detail.from} /> to <Pivot filter="hostname" value={detail.to} />
          </>
        ) : (
          <>
            Lost its name, <Untrusted text={detail.from} />
          </>
        ),
      };
    case "classified":
      return { who, what: classified(detail) };
    case "whose":
      return { who, what: <WhoseNow {...detail} /> };
    case "rogue_dhcp":
      return {
        who: <DhcpServerName server={detail.server} />,
        what: (
          <>
            {detail.allowed ? "Was" : "Is"} an unknown DHCP server
            {detail.cidr && (
              <>
                {" "}
                on <Pivot filter="net" value={detail.cidr} />
              </>
            )}
            {detail.allowed && ", and somebody has said since that it belongs there"}. Heard on <Untrusted text={detail.interface} /> of {eyeOf(detail.eye)}
          </>
        ),
      };
    case "joined":
      return {
        who,
        what: (
          <>
            Is in a network that isn't for visitors. It had been a visitor since <At date={detail.visitorSince} />
          </>
        ),
      };
    case "returned":
      return {
        who,
        what: (
          <>
            Is back, after being away since <At date={detail.since} />
          </>
        ),
      };
    case "stale":
      return {
        who,
        what: detail.unwatchedBy.length > 0 ? (
          <>
            Nobody looks for it any more since {eyesOf(detail.unwatchedBy)} left. Last seen <Ago date={detail.lastSeen} />
          </>
        ) : (
          <>
            Isn't seen any more. Last seen <Ago date={detail.lastSeen} />
          </>
        ),
      };
    case "mac_conflict":
      return {
        who,
        what: (
          <>
            Has a MAC address that's in several networks: <Pivot filter="mac" value={detail.mac} /> is in{" "}
            <Pivots filter="aspace" of={detail.spaces} />
          </>
        ),
      };
    case "edited":
      return {
        who,
        what: (
          <>
            <Untrusted text={detail.by ?? "Somebody"} /> edited {detail.fields.length > 0 ? list(detail.fields.map((f) => editNames[f] ?? f)) : "it"}
          </>
        ),
      };
    case "merged":
      return {
        who,
        what: (
          <>
            Turned out to be the same device as <Untrusted text={detail.other} />
          </>
        ),
      };
    case "notification_failed":
      return {
        who: <Untrusted text={called(detail.channel, "channel")} />,
        what: (
          <>
            Didn't get an alert
            {detail.error && (
              <>
                : <Untrusted text={detail.error} />
              </>
            )}
          </>
        ),
      };
    case "eyes":
      if (type === "eye.elsewhere") return { who: eyesOf(detail.eyes), what: "Is on a different network. Device readings are paused" };
      if (type === "eye.back") return { who: eyesOf(detail.eyes), what: "Is back on its original network" };
      return { who: eyesOf(detail.eyes), what: type === "eye.unapproved" ? unapproved : type === "eye.copied" ? copied : type === "eye.online" ? <Back {...detail} /> : <Offline {...detail} site={site} /> };
    case "overrun":
      return { who: eyeOf(detail.eye), what: <TooMuch {...detail} /> };
    case "bus":
      return {
        who: `Stream ${detail.stream}`,
        what:
          type === "bus.set_aside" ? (
            <>
              Put a message aside, because work on it failed {counted(detail.attempts, "time")}: <Untrusted text={detail.subject} />. What it was about is
              missing
            </>
          ) : (
            `Is filling up: it's ${detail.percent}% full, because its reader can't keep up or has stopped`
          ),
      };
    case "guard":
      return {
        who: bus,
        what: (
          <>
            Nobody looks for floods.{" "}
            {detail.lastLooked ? (
              <>
                The last look was <Ago date={detail.lastLooked} />
              </>
            ) : (
              "Nobody ever has"
            )}
          </>
        ),
      };
    case "worker_guard":
      return {
        who: <Untrusted text={detail.worker.name || detail.worker.id} />,
        what: detail.problem ? (
          <>
            May reach every network that its host does, because <Untrusted text={detail.problem} />
          </>
        ) : (
          "Is held back by its host's firewall guard again"
        ),
      };
    case "guessing": {
      const { mac, names, account, devices } = detail;
      const see = (search: Record<string, string>) => <Link to={`/monitor/refused?${new URLSearchParams(search)}`}>See them</Link>;
      return account
        ? { who: <PersonLink name={account} />, what: <>Somebody may be guessing this password: it was refused on {counted(devices, "device")} within an hour. <Link to={personPath(account)}>See them</Link></> }
        : { who: who ?? (mac ? <Pivot filter="mac" value={mac} /> : "A deleted device"), what: <>Somebody may be guessing here: {names} names or more were refused within an hour{mac && <>. {see({ mac })}</>}</> };
    }
    case "gear": {
      if (detail.cause === "retired") {
        const one = detail.total === 1 && detail.gear[0];
        return {
          who: one ? <Untrusted text={one.name || one.address} /> : site ? "Network gear" : <Untrusted text={detail.network} />,
          what: <>Panoptes took {one ? "it" : counted(detail.total, "device")} <Link to="/settings/switches/out-of-service">out of service</Link> <Untrusted text={detail.why} /></>,
        };
      }
      if (detail.cause === "returned") {
        const one = detail.total === 1 && detail.gear[0];
        return {
          who: one ? <Untrusted text={one.name || one.address} /> : site ? "Network gear" : <Untrusted text={detail.network} />,
          what: <>{one ? "Is" : `${counted(detail.total, "device")} are`} back <Link to="/settings/switches">in service</Link>{one && detail.why && <>. <Untrusted text={capital(detail.why)} /></>}</>,
        };
      }
      const [first] = detail.gear;
      const why = detail.why || first?.why;
      return {
        who: first ? <Untrusted text={first.name || first.address} /> : <>Network gear in {detail.network}</>,
        what: (
          <>
            {detail.total > 1 && first ? `And ${detail.total - 1} more in ${detail.network}: ` : ""}
            <Untrusted text={detail.total > 1 && first ? why || "it needs somebody to look at it" : capital(why || "it needs somebody to look at it")} />
          </>
        ),
      };
    }
    case "port_errors": {
      const [worst] = detail.ports;
      const more = detail.total - 1;
      return {
        who: who ?? <Untrusted text={called(detail.switch, "switch")} />,
        what: worst && (
          <>
            Has many errors on port <Untrusted text={worst.port} />
            {more > 0 && ` and ${counted(more, "other port")}`}: {counted(worst.errors, "error")} since <At date={worst.since} />
            {worst.damaged > 0 && `, ${worst.damaged >= worst.errors ? "" : `${worst.damaged.toLocaleString("en")} `}from damaged frames`}
          </>
        ),
      };
    }
    case "port_power":
      return {
        who: who ?? <Untrusted text={called(detail.switch, "switch")} />,
        what:
          detail.units.length > 0 ? (
            unitsSaid(detail.units)
          ) : (
            <>
              Refuses power on {detail.total > 1 ? "ports" : "port"} <Untrusted text={detail.total > detail.ports.length ? `${detail.ports.join(", ")} and ${detail.total - detail.ports.length} more` : list(detail.ports)} />
            </>
          ),
      };
    case "shut_out":
      return {
        who: <Untrusted text={detail.worker.name || detail.worker.id} />,
        what: (
          <>
            Seems to be shut out: every port that was open on {counted(detail.devices, "device")} has refused it since <At date={detail.since} />. Look for its address in your firewall
          </>
        ),
      };
    case "dhcp_network": {
      const { network, taken, all, rangeId } = detail;
      return {
        who: rangeId ? <Link className="mono" to={`/range/${rangeId}`}>{network}</Link> : <Pivot filter="net" value={network} />,
        what: `${type === "dhcp.network_full" ? "DHCP is nearly out of addresses here" : "DHCP has addresses again here"}: ${taken.toLocaleString("en")} of ${all.toLocaleString("en")} are taken`,
      };
    }
    case "rounds_stopped":
      return {
        who: detail.cidr ? <Pivot filter="net" value={detail.cidr} /> : "Several networks",
        what: !detail.until ? (
          <>
            {counted(detail.devices, "device")} stopped answering while <Untrusted text={detail.worker.name || "a worker"} /> scanned all of their ports, so only the usual ones are scanned until an administrator allows it again
          </>
        ) : (
          <>
            {counted(detail.devices, "device")} stopped answering within a day while <Untrusted text={detail.worker.name || "a worker"} /> scanned all of their ports, so that stops there until <At date={detail.until} />. Check that they work
          </>
        ),
      };
    case "rounds_off":
      return { who, what: <RoundsOff {...detail} /> };
    case "unread":
      if (!detail.switch) {
        return {
          who,
          what: (
            <>
              Hasn't been read over SNMP{detail.since && <> since <At date={detail.since} /></>}: <Untrusted text={detail.why} />
            </>
          ),
        };
      }
      return {
        who: <Untrusted text={detail.switch.name || detail.switch.id} />,
        what: detail.why ? `Isn't read now, because ${detail.why}` : "Is read again",
      };
    case "rule_trouble": {
      const [first] = detail.rules;
      if (!first) return { who: "Alert rules", what: "Changed" };
      const failing = first.problem !== "";
      if (detail.rules.length === 1) {
        return {
          who: <Link to={`/monitor/rules#${first.rule.id}`}><Untrusted text={called(first.rule, "alert rule")} /></Link>,
          what: failing ? (
            <>
              Has stopped working: <Untrusted text={first.problem} />
            </>
          ) : (
            "Works again"
          ),
        };
      }
      const names = <Untrusted text={list(detail.rules.map((r) => called(r.rule, "alert rule")))} />;
      return {
        who: <Link to="/monitor/rules">{counted(detail.rules.length, "alert rule")}</Link>,
        what: failing ? <>Have stopped working: {names}</> : <>Work again: {names}</>,
      };
    }
    case "suspended":
      return {
        who: detail.eye ? eyeOf(detail.eye) : <Untrusted text={detail.worker?.name || detail.worker?.id || "A worker"} />,
        what: `Was shut out for ${
          detail.otherName
            ? "logging in to the message bus under another name"
            : `flooding the message bus. It sent ${
                detail.heartbeats
                  ? `${detail.messages.toLocaleString("en")} heartbeats a second`
                  : `${detail.messages.toLocaleString("en")} messages and ${Math.floor(detail.bytes / 1e6)} MB a second`
              }`
        }. It's let in again after a while`,
      };
    case "search_trouble":
      return searchTrouble(detail);
    case "disk":
      return disk(type, detail);
    case "old_devices": {
      const which = <Link to="/settings/old-devices">{counted(detail.devices, "old device")}</Link>;
      if (type === "deletion.done") return { who: which, what: `${detail.devices === 1 ? "Was" : "Were"} deleted for good on ${utcDayWords(detail.at)}` };
      return { who: which, what: `Will be deleted for good from ${dayWords(detail.at)} on. Whatever has a name, a tag or a note, or is marked as known, stays` };
    }
    case "service":
      return { who, what: serviceSentence(type, detail) };
    case "cert_changed":
      return { who, what: certChanged(detail) };
    case "cert_expiring":
      return { who, what: certExpiring(detail) };
    case "page_changed":
      return { who, what: <PageChanged {...detail} /> };
    case "site_changed":
      return { who, what: <SiteChanged {...detail} /> };
    case "hostkey_changed":
      return { who, what: hostkeyChanged(detail) };
    case "moved":
      return { who, what: moved(type === "device.vlan_changed" ? "vlan_changed" : type === "device.new_on_port" ? "new_on_port" : "moved", detail.move) };
    case "switch_on_port":
      return { who, what: switchOnPort(detail) };
    case "vulnerabilities":
      return { who, what: vulnerabilities(type, detail) };
    case "rule_matched":
      return ruleMatched(detail);
  }
  return { who: type === "bus.guarded" ? bus : type === "search.reliable" ? "The search" : who, what: plain[type] ?? typeName(type) };
}

const often = (times: number) => (times < 2 ? "" : times === 2 ? "twice now " : `${times} times now `);

/** A device that isn't tried on every port any more, for a while or until somebody allows it. */
function RoundsOff({ usualScans, times, until }: Extract<EventDetail, { kind: "rounds_off" }>) {
  if (usualScans) return "Stopped answering in three usual scans in a row. Check that it works";
  return (
    <>
      Stopped answering {often(times)}while all of its ports were being scanned
      {until ? (
        <>
          , so the other ports are left alone until <At date={until} />. Check that it works
        </>
      ) : (
        `${times < 3 ? ", and was still silent in the next usual scan" : ""}. Check that it works`
      )}
    </>
  );
}

const bus = "The message bus";

/** What there's nothing more to say about. */
const plain: Record<string, string> = {
  "bus.guarded": "Somebody looks for floods again",
  "device.new": "Was seen for the first time",
  "device.returned": "Is back",
  "device.stale": "Isn't seen any more",
  "device.retired": "Hidden, because nobody had seen it for a while",
  "device.single_read_again": "Is read over SNMP again",
  "device.updated": "What's known about it was put right",
  "search.reliable": "Is all right again",
};

const copied = "Two machines use its keys: somebody has copied its machine, or stolen them";
const unapproved = "Got new keys without an administrator's token, so it gets no logins of switches";

/** Whether it was worked out or somebody said so isn't known here. That's an edit, with an entry of its own. */
export function classified({ from, to }: { from: string; to: string }): ReactNode {
  const before = <Untrusted text={kindName(from)} />;
  if (!to) return <>It isn't known any more what kind of device it is{from && <>. It was this kind: {before}</>}</>;
  const now = <Pivot filter="device.type" value={to} />;
  return from ? <>Is a different kind of device now: {now}, and not {before}</> : <>It's known now what kind of device it is: {now}</>;
}

function TooMuch({ of, interface: iface, everywhere, device, refused, early, loudest, changes }: Overrun) {
  switch (of) {
    case "overheard":
      return (
        <>
          Hears {early ? "unusually much" : "far too much"} on {iface ? <Untrusted text={iface} /> : everywhere ? "all of its networks together" : "one of its networks"}
          {loudest && (
            <>
              , about {loudest.percent}% of it from <Pivot filter="mac" value={loudest.mac} />
            </>
          )}
          . {early ? "Nothing is ignored so far" : "What it overhears there is ignored for a while"}
        </>
      );
    case "new_addresses":
      return (
        <>
          Reports more new addresses of known devices on <Untrusted text={iface} /> than there's room for, so {counted(refused, "was", "were")} left out by then
          {loudest && loudest.percent > 50 && (
            <>
              , about {loudest.percent}% of them from <Pivot filter="mac" value={loudest.mac} />
            </>
          )}
        </>
      );
    case "changes":
      return `Reports ${changes?.count.toLocaleString("en")} changes in a day, for about ${changes?.hosts.toLocaleString("en")} hosts`;
    case "sent":
      return early ? "Sends unusually much. Nothing is ignored so far" : "Sends far too much. What it sends is ignored for a while";
  }
  if (early) {
    const where = device ? called(device, "switch") : iface;
    return (
      <>
        Reports more new devices than usual on {where ? <Untrusted text={where} /> : "one of its networks"}. The next ones wait longer for a first scan
      </>
    );
  }
  return (
    <>
      Reports too many new devices on <Untrusted text={device ? called(device, "switch") : iface} />, so {counted(refused, "was", "were")} left out by then
    </>
  );
}

function Offline({ lastHeard, wholeSite, site }: EyesDetail & { site?: Named }) {
  return (
    <>
      Went offline{wholeSite && <>, so nothing is watching {site ? <Untrusted text={called(site, "site")} /> : "a site"} any more</>}
      {lastHeard && (
        <>
          . The last sign of life was <Ago date={lastHeard} />
        </>
      )}
    </>
  );
}

function Back({ lastHeard, stillOffline }: EyesDetail) {
  return (
    <>
      Came back
      {lastHeard && (
        <>
          , after being offline since <At date={lastHeard} />
        </>
      )}
      {stillOffline.length > 0 && (
        <>
          . {eyesOf(stillOffline)} {stillOffline.length === 1 ? "is" : "are"} still offline
        </>
      )}
    </>
  );
}

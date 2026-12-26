import { Link } from "react-router";
import { Face, type Front } from "../../../parts/Face";
import { useWidth } from "../../../parts/useWidth";
import { called, counted } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import type { Hit } from "../data/types";
import { lineOf, shortLineOf } from "../parts/line";
import { Point } from "../parts/accessPoints";
import { Logo } from "../parts/Logo";
import { NameInLine } from "../parts/NameInLine";
import { nameOf } from "../parts/names";
import { Pivot } from "../parts/Pivot";
import { Absence, isHere } from "../parts/presence";
import { Symbol } from "../parts/Symbol";
import { AskedLine } from "./Asked";
import { Box } from "./Choosing";
import { flagOf } from "./flag";
import { foundInLine } from "./FoundWords";
import { fitting } from "./plates";
import { knowsWhose, WhoseIs } from "./People";
import { PortPlate, wrongWords } from "./ServiceLine";

/** What a device is comes before its address on a phone, if that's no longer than this. What it runs, behind a comma, can be cut off. */
const tellable = 24;

/**
 * A result in one line: what it is, its name, its address, where it's plugged in or what it's connected through, its
 * ports, and what's wrong. If the results are from several sites, it says at which it is, unless there's room for the
 * switch, which is only at one: the same address can be there at each of them. The name can be shorter than the whole one
 * (see shortNames), which is in the title. Whose it is takes the place of what it is if that's what somebody searched for, and
 * anything is known about it.
 */
export function DeviceLine({ hit, name = nameOf(hit), front, sites = false, whose = false }: { hit: Hit; name?: string; front?: Front; sites?: boolean; whose?: boolean }) {
  const path = `/device/${encodeURIComponent(hit.id)}`;
  const [place] = hit.locations;
  const [address] = hit.addresses;
  // They're on the same port, so it can be any of them.
  const otherPoints = place?.behind?.others?.length ?? 0;
  const flag = flagOf(hit, hit.asked);
  const others = otherPoints > 0 ? ` or ${counted(otherPoints, "other")}` : "";
  const here = isHere(hit);
  const what = lineOf(hit);
  const short = shortLineOf(hit);
  // Where the word is that somebody searched for matters more than what the device is, which its symbol shows as well.
  const found = foundInLine(hit);
  const saysWhose = whose && knowsWhose(hit);
  // A number once, even if it's open over TCP and UDP.
  const open = [...Map.groupBy(hit.open, (p) => p.port)].map(([port, both]) => ({ port, matched: both.some((p) => p.matched), wrong: both.find((p) => p.wrong)?.wrong }));
  const ports = open.toSorted((a, b) => Number(b.matched) - Number(a.matched) || Number(Boolean(b.wrong)) - Number(Boolean(a.wrong)) || a.port - b.port);
  const [cell, width] = useWidth<HTMLSpanElement>(270);
  const shown = fitting(ports.map((p) => p.port), hit.moreOpen, width);
  const more = shown === undefined ? 0 : ports.length - shown + hit.moreOpen;
  return (
    <li className={["row", !here && "row--gone", (found || (short && visible(short).split(", ")[0]!.length <= tellable)) && "row--told", (!here || hit.asked.length > 0) && "row--more"].filter(Boolean).join(" ")}>
      <Box hit={hit} />
      <Symbol type={hit.type} facts={hit.facts} here={here} label={what} />
      <Link className="row__name loud" to={path} title={visible(nameOf(hit))}>
        <NameInLine name={name} />
      </Link>
      <span className="row__what" title={visible(hit.readingSummary?.join(", ") ?? found?.text ?? what)}>
        {hit.readingSummary && <span className="row__words"><Untrusted text={hit.readingSummary.join(", ")} /></span>}
        {!hit.readingSummary && found && <span className="row__words">{found.shown}</span>}
        {!hit.readingSummary && !found && saysWhose && (
          <span className="row__words">
            <WhoseIs hit={hit} />
          </span>
        )}
        {!hit.readingSummary && !found && !saysWhose && short && (
          <>
            <span className="row__logo">
              <Logo of={hit.facts} here={here} />
            </span>
            <span className="row__words">
              <Untrusted text={short} />
            </span>
          </>
        )}
      </span>
      <span className="row__ip">{address && address.ip !== nameOf(hit) && <Pivot filter="ip" value={address.ip} />}</span>
      <span className="row__face">{front && place && !place.behind && !place.somewhereBehind && <Face front={front} chosen={place.port} />}</span>
      <span className="row__at" title={titleOf(place, others)}>
        {place && (
          <span className="row__port">
            {/* Its cable isn't in the switch, so the port of the switch would send somebody to the wrong end. */}
            {place.behind ? (
              <>via <Point of={place.behind.device} />{others}</>
            ) : (
              <>
                {place.somewhereBehind && "behind "}
                <Pivot filter="switch" value={place.switch.id} label={called(place.switch, "switch")} /> <Untrusted text={place.port} />
              </>
            )}
          </span>
        )}
        {sites && hit.site && (
          <span className="row__site">
            at <Pivot filter="site" value={hit.site.name} />
          </span>
        )}
      </span>
      <span ref={cell} className="row__ports">
        {ports.slice(0, shown ?? 0).map(({ port, matched, wrong }) => (
          <PortPlate key={port} port={port} small bad={wrong !== undefined} was={!here} label={matched || wrong ? [port, matched && "which matched", wrong && wrongWords[wrong]].filter(Boolean).join(", ") : undefined} />
        ))}
        {more > 0 && (
          <Link className="word" to={`${path}/services`}>
            +{more}
          </Link>
        )}
      </span>
      {/* None of these may hide another. */}
      <span className="row__end">
        {!here && (
          <span className="row__gone">
            <Absence of={hit} />
          </span>
        )}
        <AskedLine hit={hit} />
        {flag && (
          <Link className="flag" to={flag.kind === "wrong" && flag.which ? `${path}/vulnerabilities#${encodeURIComponent(flag.which)}` : path}>
            <Untrusted text={flag.text} />
            {flag.which && (
              <span className="row__which">
                : <Untrusted text={flag.which} />
              </span>
            )}
          </Link>
        )}
      </span>
    </li>
  );
}

/** What the line has no room for: that it's not on the port itself. */
function titleOf(place: Hit["locations"][number] | undefined, others: string): string | undefined {
  if (!place) return undefined;
  const port = `${called(place.switch, "switch")} ${place.port}`;
  if (place.behind) return visible(`Behind ${called(place.behind.device, "access point")}${others}, on ${port}`);
  return place.somewhereBehind ? visible(`Somewhere behind ${port}, and not plugged in there`) : undefined;
}

import { useQuery } from "@tanstack/react-query";
import { useRef, useState, type CSSProperties } from "react";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { SelectField } from "../../../parts/fields";
import { Headline } from "../../../parts/Headline";
import { QueryLink } from "../../../parts/QueryLink";
import { SearchBar } from "../../../parts/SearchBar";
import { useChoices } from "../../../parts/useChoices";
import { useMoreRows } from "../../../parts/useMoreRows";
import { counted } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { useTitle } from "../../../shell/useTitle";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { sitesQuery, useMapApi } from "../../map/data/source";
import { OffButton, VlanOffAnswer, type Asking } from "../../map/VlanOff";
import { Bar } from "../Bar";
import { usePortsApi, vlansQuery } from "../data/source";
import type { Vlan } from "../data/types";
import { contains, parseAddress, parseNetwork } from "../../search/data/sample/net";
import { SettledField } from "../Filters";
import { PortTabs } from "../PortTabs";
import "../ports.css";
import "./vlans.css";

/** More lines than this only come once somebody asks. There can be 4,094. */
const most = 300;

const isEmpty = (v: Vlan) => v.devices === 0;

/** The VLANs of all switches: what they're called, on how many ports they are, and which of them nobody is in. Those in use come first. */
export default function VlansPage() {
  const admin = useSession().session.role === "admin";
  const [{ site, find, who: whoever, off }, choose] = useChoices("site", "find", "who", "off");
  const { data: sites } = useQuery(sitesQuery(useMapApi()));
  const { data, error, refetch, isPlaceholderData } = useQuery(vlansQuery(usePortsApi(), site));
  const [all, setAll] = useState(false);
  useTitle("VLANs");
  const returning = useRef<number | "pull">(undefined);
  const asked = /^\d{1,4}$/.test(off) ? Number(off) : undefined;
  const pull: Asking = { asked: asked !== undefined, returning, ask: (vlan) => choose({ off: String(vlan) }) };
  const found = data?.filter((v) => fits(v, find));
  // Switches know hundreds that nobody is in, so it starts with the others. Whoever looks for one finds it among all of them.
  const first = !find && found?.some((v) => !isEmpty(v)) ? "somebody" : "";
  const who = whoever === "nobody" || whoever === "somebody" ? whoever : whoever === "all" ? "" : first;
  const listed = found?.filter((v) => !who || isEmpty(v) === (who === "nobody")) ?? [];
  const showMore = useMoreRows(all ? listed.length : most, false, () => setAll(true));
  const read = sites?.filter((s) => s.polled > 0 || s.id === site) ?? [];
  const chose = Boolean(site || find || who);
  const nothing = data?.length === 0 && !chose;
  // If nobody is in any of them, a column that says so for each says nothing.
  const devices = who !== "nobody";
  const networks = listed.some((v) => v.networks.length > 0);
  const largest = Math.max(1, ...listed.map((v) => v.devices));
  if (asked !== undefined) {
    return (
      <div className="portspage vlanoff__page">
        <SearchBar />
        <PortTabs />
        <h1 className="visually-hidden">VLANs</h1>
        <VlanOffAnswer
          key={asked}
          pick={{ siteId: site, node: "", vlan: asked }}
          close={() => {
            returning.current = asked;
            choose({ off: "" });
          }}
        />
      </div>
    );
  }
  return (
    <div className="portspage">
      <SearchBar />
      <PortTabs />
      <Headline
        // Until the answer comes, the list is that of another site.
        count={error || !data || nothing || isPlaceholderData ? undefined : listed.length}
        what={
          error || !data || nothing ? (
            "VLANs"
          ) : (
            <>
              {listed.length === 1 && !isPlaceholderData ? "VLAN" : "VLANs"}
              {site && <> at {read.some((s) => s.id === site) ? <Untrusted text={read.find((s) => s.id === site)!.name} /> : "one site"}</>}
              {who && ` with ${who} there`}
              {find && (
                <>
                  , with “<Untrusted text={find} />”
                </>
              )}
            </>
          )
        }
        below={
          chose && (
            <button className="portspage__all" type="button" onClick={() => choose({ site: "", find: "", who: "all" })}>
              Show every VLAN
            </button>
          )
        }
      />
      {!nothing && !error && (
        <>
          <Bar
            label="VLANs by whether anybody is there"
            parts={
              found && !isPlaceholderData ? [
                { name: "somebody", count: found.filter((v) => !isEmpty(v)).length, words: "with somebody there", look: "solid" },
                { name: "nobody", count: found.filter(isEmpty).length, words: "with nobody there", look: "hollow" },
              ] : undefined
            }
            chosen={who || undefined}
            pressed={who || undefined}
            onPress={(name) => choose({ who: name === who ? "all" : name })}
          />
          <form className="vlans__find" role="search" aria-label="Find a VLAN" onSubmit={(event) => event.preventDefault()}>
            <SettledField label="Find a VLAN" name="find" placeholder="Its number, a name or an address" value={find} onChange={(find) => choose({ find })} />
            {read.length > 1 && (
              <SelectField label="Site" name="site" value={site} onChange={(e) => choose({ site: e.target.value })}>
                <option value="">Every site</option>
                {read.map(({ id, name }) => (
                  <option key={id} value={id}>
                    {visible(name)}
                  </option>
                ))}
              </SelectField>
            )}
          </form>
        </>
      )}
      {error ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : !data ? (
        <p role="status">Loading the VLANs…</p>
      ) : nothing ? (
        <Notice title="No switch has told of a VLAN yet" actions={admin && <Link to="/settings/switches">Set up your switches</Link>} />
      ) : listed.length === 0 ? (
        <Notice title="No VLAN is like that" />
      ) : (
        <>
          <table className={isPlaceholderData ? "vlans vlans--stale" : "vlans"} aria-label="VLANs" aria-busy={isPlaceholderData}>
            <thead>
              <tr>
                {["VLAN", "Name", ...(networks ? ["Network"] : []), ...(devices ? ["Devices now"] : []), "Ports", "Switches", "Impact"].map((c) => (
                  <th key={c} scope="col" className={c === "Network" ? "vlans__network" : c === "Switches" ? "vlans__switches" : undefined}>
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {listed.slice(0, all ? undefined : most).map((v) => (
                <Line key={v.id} vlan={v} site={site} networks={networks} largest={devices ? largest : undefined} pull={pull} />
              ))}
            </tbody>
          </table>
          {!all && listed.length > most && (
            <button className="word portspage__more" type="button" onClick={showMore}>
              Show all {listed.length.toLocaleString("en")}
            </button>
          )}
        </>
      )}
    </div>
  );
}

/** Whether a VLAN is what somebody looks for: by the start of its number, a part of a name, or its network or an address in it. */
function fits({ id, names, wifiNames, networks }: Vlan, find: string): boolean {
  const text = find.trim().toLowerCase();
  const address = parseAddress(text);
  return (
    String(id).startsWith(text) ||
    names.some((name) => name.toLowerCase().includes(text)) ||
    wifiNames.some((name) => name.toLowerCase().includes(text)) ||
    networks.some(({ cidr, name }) => {
      const network = address && parseNetwork(cidr);
      return name.toLowerCase().includes(text) || cidr.startsWith(text) || Boolean(network && contains(network, address));
    })
  );
}

/**
 * What a VLAN is called and which network that is, line by line. Switches that aren't connected can use one number for different
 * networks, each with its own name for it. Names that no network belongs to share the line of the most common one.
 */
function namesOf({ names, networks }: Vlan): { name: string; others: string[]; networks: string[] }[] {
  // If there's only one name, a router that has none for it means the same.
  const only = names.length === 1 ? names[0]! : "";
  const by = Map.groupBy(networks, (n) => n.name || only);
  const without = names.filter((name) => !by.has(name));
  const lines = [...by].map(([name, all]) => ({ name, others: [] as string[], networks: all.map((n) => n.cidr) }));
  if (without.length === 0 && lines.length > 0) return lines;
  const rest = { name: without[0] ?? "", others: without.slice(1), networks: [] };
  return without[0] === names[0] ? [rest, ...lines] : [...lines, rest];
}

function Line({ vlan, site, networks, largest, pull }: { vlan: Vlan; site: string; /** Whether any of them has a network. */ networks: boolean; /** How many devices are in the fullest one. Not set if that isn't shown. */ largest?: number; pull: Asking }) {
  const { id, moreNetworks, untaggedPorts, taggedPorts, switches, devices, query } = vlan;
  const lines = namesOf(vlan);
  // The list of names is capped separately. A name beside a network is already visible.
  const shown = lines.filter(({ name }) => name && !vlan.names.includes(name)).length;
  const moreNames = Math.max(0, vlan.moreNames - shown);
  const ports = untaggedPorts + taggedPorts;
  return (
    <tr className="vlans__line">
      <th scope="row" className="vlans__id">
        <span className={devices > 0 ? "vlans__plate" : "vlans__plate vlans__plate--empty"}>{id}</span>
      </th>
      <td className="vlans__names" colSpan={networks ? 2 : undefined}>
        {lines.map(({ name, others, networks: its }, i) => {
          const last = i === lines.length - 1;
          return (
            <div key={name} className={networks ? "vlans__pair" : undefined}>
              <span className="vlans__name">
                {name ? <Untrusted text={name} /> : <span className="quiet">No name</span>}
                {(others.length > 0 || (last && moreNames > 0)) && (
                  <span className="quiet">
                    {others.length > 0 && " also "}
                    {others.map((other, i) => (
                      <span key={other}>
                        {i > 0 && ", "}
                        <Untrusted text={other} />
                      </span>
                    ))}
                    {last && moreNames > 0 && ` and ${moreNames.toLocaleString("en")} more`}
                  </span>
                )}
              </span>
              {(its.length > 0 || (last && moreNetworks > 0)) && (
                <span className="vlans__networks">
                  {its.map((cidr) => (
                    <span key={cidr}>{cidr}</span>
                  ))}
                  {last && moreNetworks > 0 && <span className="quiet">and {moreNetworks.toLocaleString("en")} more</span>}
                </span>
              )}
            </div>
          );
        })}
        {vlan.wifiNames.length > 0 && (
          <div className="vlans__wifi">
            <span className="quiet">Wi-Fi </span>
            {vlan.wifiNames.map((name, i) => (
              <span key={name}>{i > 0 && ", "}<Untrusted text={name} /></span>
            ))}
            {vlan.moreWifiNames > 0 && <span className="quiet"> and {vlan.moreWifiNames.toLocaleString("en")} more</span>}
          </div>
        )}
      </td>
      {largest !== undefined && (
        <td className="vlans__devices">
          {devices > 0 ? (
            <>
              <QueryLink query={query} label={`${counted(devices, "device")} in VLAN ${id}`}>
                {counted(devices, "device")}
              </QueryLink>
              <span className="vlans__bar" aria-hidden="true" style={{ "--length": `${(100 * devices) / largest}%` } as CSSProperties} />
            </>
          ) : (
            <span className="quiet">Nobody there</span>
          )}
        </td>
      )}
      <td className="vlans__ports">
        {ports > 0 ? (
          <>
            <Link to={`/ports?${new URLSearchParams({ vlan: String(id), ...(site && { site }) })}`} aria-label={`${counted(ports, "port")} with VLAN ${id}`}>
              {counted(ports, "port")}
            </Link>
            <span className="quiet"> {split(untaggedPorts, taggedPorts)}</span>
          </>
        ) : (
          <span className="quiet">On no port</span>
        )}
      </td>
      <td className="vlans__switches">{switches > 0 ? counted(switches, "switch", "switches") : <span className="quiet">None tells of it</span>}</td>
      <td className="vlans__off">
        <OffButton vlan={id} pull={pull} label={`What if VLAN ${id} is off?`}>
          What if VLAN {id} is off?
        </OffButton>
      </td>
    </tr>
  );
}

const split = (untagged: number, tagged: number): string =>
  tagged === 0 ? "untagged" : untagged === 0 ? "tagged" : `${untagged.toLocaleString("en")} untagged, ${tagged.toLocaleString("en")} tagged`;

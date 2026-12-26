import { useQuery } from "@tanstack/react-query";
import { useState, type CSSProperties } from "react";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { SelectField } from "../../../parts/fields";
import { Headline } from "../../../parts/Headline";
import { QueryLink } from "../../../parts/QueryLink";
import { SearchBar } from "../../../parts/SearchBar";
import { useChoices } from "../../../parts/useChoices";
import { counted } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { useTitle } from "../../../shell/useTitle";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { sitesQuery, useMapApi } from "../../map/data/source";
import { Bar } from "../Bar";
import { usePortsApi, vlansQuery } from "../data/source";
import type { Vlan } from "../data/types";
import { SettledField } from "../Filters";
import { PortTabs } from "../PortTabs";
import "../ports.css";
import "./vlans.css";

/** More lines than this only come once somebody asks. There can be 4,094. */
const most = 300;

const isEmpty = (v: Vlan) => v.devices === 0;

/** The VLANs of all switches: what they're called, on how many ports they are, and which of them nobody is in. */
export default function VlansPage() {
  const admin = useSession().session.role === "admin";
  const [{ site, find, who: whoever }, choose] = useChoices("site", "find", "who");
  const who = whoever === "nobody" || whoever === "somebody" ? whoever : "";
  const { data: sites } = useQuery(sitesQuery(useMapApi()));
  const { data, error, refetch, isPlaceholderData } = useQuery(vlansQuery(usePortsApi(), site));
  const [all, setAll] = useState(false);
  useTitle("VLANs");
  const found = data?.filter((v) => fits(v, find));
  const listed = found?.filter((v) => !who || isEmpty(v) === (who === "nobody")) ?? [];
  const read = sites?.filter((s) => s.polled > 0 || s.id === site) ?? [];
  const chose = Boolean(site || find || who);
  const nothing = data?.length === 0 && !chose;
  // If nobody is in any of them, a column that says so for each says nothing.
  const devices = who !== "nobody";
  const largest = Math.max(1, ...listed.map((v) => v.devices));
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
            <button className="portspage__all" type="button" onClick={() => choose({ site: "", find: "", who: "" })}>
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
            onPress={(name) => choose({ who: name === who ? "" : name })}
          />
          <form className="vlans__find" role="search" aria-label="Find a VLAN" onSubmit={(event) => event.preventDefault()}>
            <SettledField label="Find a VLAN" name="find" placeholder="Its number, or a name" value={find} onChange={(find) => choose({ find })} />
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
                {["VLAN", "Name", ...(devices ? ["Devices now"] : []), "Ports", "Switches"].map((c) => (
                  <th key={c} scope="col">
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {listed.slice(0, all ? undefined : most).map((v) => (
                <Line key={v.id} vlan={v} site={site} largest={devices ? largest : undefined} />
              ))}
            </tbody>
          </table>
          {!all && listed.length > most && (
            <button className="word portspage__more" type="button" onClick={() => setAll(true)}>
              Show all {listed.length.toLocaleString("en")}
            </button>
          )}
        </>
      )}
    </div>
  );
}

/** Whether a VLAN is what somebody looks for: by the start of its number, or a part of a name. */
function fits({ id, names }: Vlan, find: string): boolean {
  const text = find.trim().toLowerCase();
  return String(id).startsWith(text) || names.some((name) => name.toLowerCase().includes(text));
}

function Line({ vlan: { id, names, moreNames, untaggedPorts, taggedPorts, switches, devices, query }, site, largest }: { vlan: Vlan; site: string; /** How many devices are in the fullest one. Not set if that isn't shown. */ largest?: number }) {
  const [name, ...others] = names;
  const ports = untaggedPorts + taggedPorts;
  return (
    <tr className="vlans__line">
      <th scope="row" className="vlans__id">
        <span className={devices > 0 ? "vlans__plate" : "vlans__plate vlans__plate--empty"}>{id}</span>
      </th>
      <td className="vlans__name">
        {name ? <Untrusted text={name} /> : <span className="quiet">No name</span>}
        {others.length > 0 && (
          <span className="quiet">
            {" "}
            also {others.map((other, i) => (
              <span key={other}>
                {i > 0 && ", "}
                <Untrusted text={other} />
              </span>
            ))}
            {moreNames > 0 && ` and ${moreNames.toLocaleString("en")} more`}
          </span>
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
    </tr>
  );
}

const split = (untagged: number, tagged: number): string =>
  tagged === 0 ? "untagged" : untagged === 0 ? "tagged" : `${untagged.toLocaleString("en")} untagged, ${tagged.toLocaleString("en")} tagged`;

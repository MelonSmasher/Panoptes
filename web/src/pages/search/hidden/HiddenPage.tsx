import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { dayWords } from "../../../parts/dates";
import { DeviceName } from "../../../parts/DeviceName";
import { TextField } from "../../../parts/fields";
import { Headline } from "../../../parts/Headline";
import { useChoices } from "../../../parts/useChoices";
import { useSettled } from "../../../parts/useSettled";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { TopBar } from "../../../shell/TopBar";
import { useTitle } from "../../../shell/useTitle";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { hiddenQuery } from "../data/queries";
import type { HiddenDevice } from "../data/types";
import { QueryBar } from "../query/QueryBar";
import { Pages } from "../results/Results";
import "./hidden.css";

/** The devices that lists and the search leave out, because nobody has seen them for long. Visitors go after a day, so they're by themselves. */
export default function HiddenPage() {
  const [{ q, page: at, visitors }, choose] = useChoices("q", "page", "visitors");
  const visiting = visitors === "yes";
  const pathOf = (more: Record<string, string>) => {
    const params = new URLSearchParams({ ...(q && { q }), ...(visiting && { visitors }), ...more });
    return params.size > 0 ? `/hidden?${params}` : "/hidden";
  };
  const page = Math.max(1, Math.trunc(Number(at)) || 1);
  const { data, error, refetch, isPlaceholderData } = useQuery(hiddenQuery(useSearchApi(), q, page, visiting));
  useTitle("Hidden devices");
  return (
    <>
      <TopBar>
        <QueryBar />
      </TopBar>
      <Headline
        count={error ? undefined : data?.total}
        what={
          <>
            {error || !data ? (visiting ? "Hidden visitors" : "Hidden devices") : `hidden ${visiting ? "visitor" : "device"}${data.total === 1 ? "" : "s"}`}
            {q && data && !error && (
              <>
                {" "}
                with “<Untrusted text={q} />”
              </>
            )}
          </>
        }
        below={
          visiting ? (
            <>
              They've only been in networks for visitors, and nobody has seen them for a day. When one turns up again, it's back with its history. <Link to={q ? `/hidden?${new URLSearchParams({ q })}` : "/hidden"}>Show the other hidden devices</Link>
            </>
          ) : (
            <>
              Nobody has seen them for 90 days, for 30 if their MAC address is randomized, or for one if they never had an IP address either. When one turns up again, it's back in the lists with its history.
              {data && data.visitors > 0 && (
                <>
                  {" "}
                  {data.visitors === 1 ? "A visitor is" : `${data.visitors.toLocaleString("en")} visitors are`} hidden too. <Link to={`/hidden?${new URLSearchParams({ ...(q && { q }), visitors: "yes" })}`}>Show {data.visitors === 1 ? "that one" : "those"}</Link>
                </>
              )}
            </>
          )
        }
      />
      <div className="hidden">
        <Find wanted={q} onChange={(q) => choose({ q, page: "" })} />
        {error ? (
          <ErrorNotice error={error} onRetry={() => void refetch()} />
        ) : !data ? (
          <p role="status">Looking…</p>
        ) : data.devices.length > 0 ? (
          <>
            <Days devices={data.devices} stale={isPlaceholderData} />
            <Pages page={page} lastPage={data.lastPage} pathOf={(page) => pathOf({ page: String(page) })} />
          </>
        ) : data.total > 0 ? (
          <Notice title="The list doesn't go this far" actions={<Link to={pathOf({})}>Back to the first page</Link>} />
        ) : q ? (
          <Notice title={`No hidden ${visiting ? "visitor" : "device"} matches`} actions={<Link to={visiting ? "/hidden?visitors=yes" : "/hidden"}>See all hidden {visiting ? "visitors" : "devices"}</Link>}>
            <p>This looks for names, MAC addresses and the IP addresses that they had. A part is enough, such as the end of a MAC address.</p>
          </Notice>
        ) : (
          <Notice title={visiting ? "No visitor is hidden" : data.visitors > 0 ? "Only visitors are hidden" : "Nothing is hidden"}>
            <p>{visiting ? "The visitors of the last day are in the search, with visitor:true." : `Every ${data.visitors > 0 ? "other " : ""}device that Panoptes knows is in the search.`}</p>
          </Notice>
        )}
      </div>
    </>
  );
}

function Find({ wanted, onChange }: { wanted: string; onChange: (wanted: string) => void }) {
  const [text, setText] = useState(wanted);
  const settled = useSettled(text, 300).trim();
  useEffect(() => {
    if (settled !== wanted) onChange(settled);
    // Only what's typed here changes it. When the address does, such as with the back button, the field follows.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [settled]);
  useEffect(() => setText((text) => (text.trim() === wanted ? text : wanted)), [wanted]);
  return (
    <form className="hidden__find" role="search" aria-label="Find a hidden device" onSubmit={(event) => event.preventDefault()}>
      <TextField label="Find one of them" name="q" type="search" placeholder="A name, a MAC or an IP address" value={text} onChange={(event) => setText(event.target.value)} />
    </form>
  );
}

function Days({ devices, stale }: { devices: HiddenDevice[]; stale: boolean }) {
  // Two networks can use the same addresses.
  const spaces = new Set(devices.flatMap((d) => d.space?.id ?? [])).size > 1;
  return (
    <div className={stale ? "hidden__days hidden__days--stale" : "hidden__days"} aria-busy={stale}>
      {[...Map.groupBy(devices, (d) => dayWords(d.hidden))].map(([day, those]) => (
        <section key={day} className="hidden__day">
          <h2>Since {day}</h2>
          <ul>
            {those.map((device) => (
              <Row key={device.id} device={device} space={spaces} />
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}

function Row({ device: { id, name, mac, vendor, randomized, ip, space, lastSeen }, space: withSpace }: { device: HiddenDevice; space: boolean }) {
  return (
    <li>
      <Link className="hidden__name loud" to={`/device/${encodeURIComponent(id)}`}>
        <DeviceName text={name || ip || mac || "A device without a name"} name />
      </Link>
      <span className="hidden__at">
        {ip && (
          <Link className="mono" to={`/address/${encodeURIComponent(ip)}`}>
            {ip}
          </Link>
        )}
        {ip && withSpace && space && (
          <span className="quiet">
            {" "}
            in <Untrusted text={space.name} />
          </span>
        )}
      </span>
      <span className="hidden__mac mono">{mac}</span>
      <span className="hidden__maker">{vendor ? <Untrusted text={vendor} /> : randomized && <span className="quiet">Randomized address</span>}</span>
      <span className="hidden__seen quiet">Last seen {dayWords(lastSeen)}</span>
    </li>
  );
}

import { useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { describeError } from "../../../api/errors";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { dayWords } from "../../../parts/dates";
import { called, list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { decisionsQuery } from "../data/queries";
import type { Decision, Outline, Part } from "../data/same";
import type { Device, Hit } from "../data/types";
import { nameOf } from "../parts/names";
import { NotCertain, SameFailed, type Deciding } from "../parts/Same";

const asked = 6;

/** What people have decided about which device this is, and a way to do that. */
export function Belongs({ device, deciding }: { device: Device; deciding: Deciding }) {
  const editor = mayEdit(useSession().session);
  const { data } = useQuery(decisionsQuery(useSearchApi(), device.id));
  const [open, setOpen] = useState<"merge" | "split">();
  if (!data || (!editor && data.decisions.length === 0)) return null;
  const parts = partsOf(data.device);
  const close = () => setOpen(undefined);
  return (
    <section className="belongs" aria-labelledby="belongs">
      <h2 id="belongs">One device, or two?</h2>
      {data.decisions.length > 0 && (
        <ul>
          {data.decisions.map((d) => (
            <li key={d.id}>
              <p>
                <What decision={d} />
                <span className="quiet">
                  {" "}
                  <Untrusted text={d.by || "Somebody"} />, <time dateTime={d.at.toISOString()}>{dayWords(d.at)}</time>
                </span>
              </p>
              {editor &&
                (d.canUndo ? (
                  <button className="button button--quiet" type="button" disabled={deciding.busy} onClick={() => deciding.undo(device.id, d.id, "form")}>
                    Undo<span className="visually-hidden">: {visible(called(d.other))}</span>
                  </button>
                ) : (
                  <span className="quiet">Undo the newer one first</span>
                ))}
            </li>
          ))}
        </ul>
      )}
      {editor && open === undefined && (
        <div className="belongs__do">
          <button className="button button--quiet" type="button" onClick={() => setOpen("merge")}>
            It's the same as another one
          </button>
          {parts.length > 1 && (
            <button className="button button--quiet" type="button" onClick={() => setOpen("split")}>
              A part of it is another one
            </button>
          )}
        </div>
      )}
      {open === "merge" && <Merge device={device} deciding={deciding} onClose={close} />}
      {open === "split" && <Split device={device} parts={parts} deciding={deciding} onClose={close} />}
      {open === undefined && <SameFailed failed={deciding.failed} at={device.id} from="form" />}
    </section>
  );
}

/** The two mostly have the same name, so it says which addresses it was about. */
function What({ decision: { what, other, macs, ips } }: { decision: Decision }) {
  const name = <Untrusted text={called(other)} />;
  const link = <Link to={`/device/${encodeURIComponent(other.id)}`}>{name}</Link>;
  const which = <span className="mono">{visible(list(macs.length > 0 ? macs : ips))}</span>;
  switch (what) {
    case "merged":
      return <>{name} with {which} was merged into it by hand.</>;
    case "split_off":
      return <>{which} was split off by hand, and is {link} now.</>;
    case "split_from":
      return <>It was split off by hand from {link}.</>;
    case "kept_apart":
      return <>It isn't the same as {link}.</>;
  }
}

interface FormProps {
  device: Device;
  deciding: Deciding;
  onClose(): void;
}

/** Finds another device, and says what the two would be together. */
function Merge({ device, deciding, onClose }: FormProps) {
  const api = useSearchApi();
  const id = useId();
  const [query, setQuery] = useState("");
  const [other, setOther] = useState<Hit>();
  const found = useQuery({
    queryKey: ["search", "to-merge", query],
    queryFn: ({ signal }) => api.search({ query: `(${query}) status:active,stale,provisional`, page: 1, pageSize: asked + 1, facets: [] }, signal),
    enabled: query !== "",
    retry: false,
  });
  const preview = useQuery({
    queryKey: ["preview-merge", device.id, other?.id],
    queryFn: ({ signal }) => api.previewMerge(device.id, other!.id, signal),
    enabled: other !== undefined && !deciding.busy,
    retry: false,
  });
  const hits = found.data?.hits.filter((h) => h.id !== device.id).slice(0, asked);
  const mistake = found.data?.parsed.errors[0]?.message ?? (found.error && describeError(found.error).title);

  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setOther(undefined);
    setQuery(String(new FormData(event.currentTarget).get("query")).trim());
  }

  return (
    <div className="belongs__form" role="group" aria-labelledby={`${id}-title`} onKeyDown={(event) => event.key === "Escape" && onClose()}>
      <h3 id={`${id}-title`}>Which one is it the same as?</h3>
      <form className="field" onSubmit={search}>
        <label htmlFor={id}>Its name or one of its addresses</label>
        <div className="field__with">
          <input id={id} name="query" className="input" autoFocus autoComplete="off" spellCheck={false} />
          <button className="button button--quiet" type="submit">
            Find
          </button>
        </div>
      </form>
      {mistake && (
        <p role="alert" className="form__error">
          {visible(mistake)}
        </p>
      )}
      {found.isFetching && <p role="status">Looking…</p>}
      {hits && !mistake && (
        <fieldset className="belongs__found">
          <legend>{hits.length > 0 ? "Found" : "No other device matches"}</legend>
          {hits.map((hit) => (
            <label key={hit.id}>
              <input type="radio" name="other" checked={other?.id === hit.id} onChange={() => setOther(hit)} />
              <span>
                <Untrusted text={nameOf(hit)} />
                <span className="quiet">
                  <Untrusted text={[...hit.addresses.slice(0, 1).map((a) => a.ip).filter((ip) => ip !== nameOf(hit)), ...hit.vendors.slice(0, 1), hit.site?.name].filter(Boolean).join(", ")} />
                </span>
              </span>
            </label>
          ))}
        </fieldset>
      )}
      {preview.error && (
        <p role="alert" className="form__error">
          They can't be one device. {visible(describeError(preview.error).detail)}
        </p>
      )}
      {preview.data && other && (
        <div className="belongs__then">
          <p>
            Together, they'd be <strong><Untrusted text={called(preview.data.merged)} /></strong>
            {preview.data.swapped && ", because this one can only become a part of the other"}:
          </p>
          <In outline={preview.data.merged} />
          <p>Their histories and your notes on both come together too. You can undo it.</p>
        </div>
      )}
      <SameFailed failed={deciding.failed} at={device.id} from="form" />
      <div className="form__buttons">
        <button className="button" type="button" disabled={!preview.data || !other || deciding.busy} onClick={() => deciding.merge(device.id, other!.id, onClose)}>
          Make them one device
        </button>
        <button className="button button--quiet" type="button" onClick={onClose}>
          Cancel
        </button>
      </div>
    </div>
  );
}

function In({ outline: { macs, ips, tags } }: { outline: Outline }) {
  return (
    <dl>
      <dt>MAC</dt>
      <dd className="mono">{macs.length > 0 ? macs.map((m) => <div key={`${m.mac} ${m.space?.id}`}>{m.mac}</div>) : "none"}</dd>
      <dt>{ips.length === 1 ? "Address" : "Addresses"}</dt>
      <dd className="mono">{ips.length > 0 ? ips.map((a) => <div key={`${a.ip} ${a.space.id}`}>{a.ip}</div>) : "none now"}</dd>
      {tags.length > 0 && (
        <>
          <dt>Tags</dt>
          <dd>
            <Untrusted text={list(tags)} />
          </dd>
        </>
      )}
    </dl>
  );
}

interface Choice {
  key: string;
  part: Part;
  title: string;
  /** What goes along, or who made it. */
  about: string;
}

/** Each MAC address with the addresses that it's used at, and then those that nobody knows one for. */
function partsOf({ macs, ips }: Outline): Choice[] {
  return [
    ...macs.map(({ mac, vendor, space }): Choice => {
      const at = ips.filter((a) => a.mac === mac).map((a) => a.ip);
      return { key: `${mac} ${space?.id}`, part: { mac, space: space?.id }, title: mac, about: [at.length > 0 ? `at ${list(at)}` : "at no address now", vendor, space && `only in ${space.name}`].filter(Boolean).join(", ") };
    }),
    ...ips.filter((a) => !a.mac).map(({ ip, space }): Choice => ({ key: `${ip} ${space.id}`, part: { ip, space: space.id }, title: ip, about: "nobody knows a MAC address for it" })),
  ];
}

/** Chooses what isn't a part of the device after all. */
function Split({ device, parts, deciding, onClose }: FormProps & { parts: Choice[] }) {
  const api = useSearchApi();
  const id = useId();
  const [chosen, setChosen] = useState<string[]>([]);
  const off = parts.filter((p) => chosen.includes(p.key)).map((p) => p.part);
  const all = off.length === parts.length;
  const preview = useQuery({
    queryKey: ["preview-split", device.id, off],
    queryFn: ({ signal }) => api.previewSplit(device.id, off, signal),
    enabled: off.length > 0 && !all && !deciding.busy,
    retry: false,
  });
  return (
    <form
      className="belongs__form"
      aria-labelledby={`${id}-title`}
      onKeyDown={(event) => event.key === "Escape" && onClose()}
      onSubmit={(event) => {
        event.preventDefault();
        deciding.split(device.id, off, onClose);
      }}
    >
      <h3 id={`${id}-title`}>What isn't a part of it?</h3>
      <fieldset className="belongs__found">
        <legend className="visually-hidden">Its parts</legend>
        {parts.map(({ key, title, about }, i) => (
          <label key={key}>
            <input type="checkbox" autoFocus={i === 0} checked={chosen.includes(key)} onChange={(event) => setChosen(event.target.checked ? [...chosen, key] : chosen.filter((k) => k !== key))} />
            <span>
              <span className="mono">{title}</span>
              <span className="quiet">
                <Untrusted text={about} />
              </span>
            </span>
          </label>
        ))}
      </fieldset>
      {all && <p>Leave at least one, or nothing would be left of this device.</p>}
      {preview.error && (
        <p role="alert" className="form__error">
          That can't be split off. {visible(describeError(preview.error).detail)}
        </p>
      )}
      {preview.data && !all && off.length > 0 && (
        <p>
          It would be a device of its own, called <strong><Untrusted text={called(preview.data.off)} /></strong>. What has answered there goes along, and your notes and tags stay here. You can undo it.
          <NotCertain shared={preview.data.shared} />
        </p>
      )}
      <SameFailed failed={deciding.failed} at={device.id} from="form" />
      <div className="form__buttons">
        <button className="button" type="submit" disabled={!preview.data || all || off.length === 0 || deciding.busy}>
          Split it off
        </button>
        <button className="button button--quiet" type="button" onClick={onClose}>
          Cancel
        </button>
      </div>
    </form>
  );
}

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { describeError } from "../../../api/errors";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { called } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { momentWords } from "../../../parts/dates";
import type { LikelySame, Part, SharedTime } from "../data/same";
import { few } from "./contest";
import "../../../parts/form.css";
import "./same.css";

/** What came of a decision, and which device it was asked at. */
interface News {
  at: string;
  said: ReactNode;
  /** The decision, to take it back. */
  undo?: string;
}

type From = "hint" | "news" | "form";

/** What people can say about which device is which, and what came of the last time that somebody did. */
export interface Deciding {
  news?: News;
  busy: boolean;
  /** What went wrong, at which device, and where on the page somebody had pressed the button. */
  failed?: { at: string; from: From; error: unknown };
  merge(id: string, other: string, done?: () => void): void;
  keepApart(id: string, other: string): void;
  split(id: string, off: Part[], done?: () => void): void;
  undo(id: string, decision: string, from: From): void;
}

/** How long it takes until a search finds what has just changed, in milliseconds. */
const indexed = 2500;

export function useDeciding(): Deciding {
  const api = useSearchApi();
  const queries = useQueryClient();
  const [news, setNews] = useState<News>();
  const { mutate, isPending, error, variables } = useMutation({
    mutationFn: ({ decide }: { at: string; from: From; decide(): Promise<Omit<News, "at">>; done?: () => void }) => decide(),
    onSuccess: (said, { at, done }) => {
      setNews({ at, ...said });
      done?.();
      // Which device is which shows nearly everywhere. The search needs a moment.
      setTimeout(() => void queries.invalidateQueries({ queryKey: ["search"] }), indexed);
      return queries.invalidateQueries();
    },
  });
  return {
    news,
    busy: isPending,
    failed: error ? { at: variables!.at, from: variables!.from, error } : undefined,
    merge: (at, other, done) =>
      mutate({
        at,
        from: done ? "form" : "hint",
        done,
        async decide() {
          const { id, decision } = await api.merge(at, other);
          // Sometimes only the other one can stay.
          const one = id === at ? "one device" : <Link to={`/device/${encodeURIComponent(id)}`}>one device</Link>;
          return { said: <>They're {one} now. That stays, whatever is seen of it.</>, undo: decision };
        },
      }),
    keepApart: (at, other) => mutate({ at, from: "hint", decide: async () => ({ said: "They're two devices. Panoptes won't ask about these two again.", undo: await api.keepApart(at, other) }) }),
    split: (at, off, done) =>
      mutate({
        at,
        from: "form",
        done,
        async decide() {
          const { id, decision, shared } = await api.split(at, off);
          return { said: <>That's <Link to={`/device/${encodeURIComponent(id)}`}>a device of its own</Link> now. It stays one, whatever is seen of it.<NotCertain shared={shared} /></>, undo: decision };
        },
      }),
    undo: (at, decision, from) =>
      mutate({
        at,
        from,
        async decide() {
          const { decision: again, shared } = await api.undo(decision);
          if (again) return { said: "That's undone. They're one device again.", undo: again };
          // With an address that both have used since, that would be too much to say.
          return { said: shared.length > 0 ? <>That's undone.<NotCertain shared={shared} /></> : "That's undone. Everything is as it was before." };
        },
      }),
  };
}

/** What can't be told apart any more of two that were one for a while. It says nothing if there's no such address. */
export function NotCertain({ shared }: { shared: SharedTime[] }) {
  if (shared.length === 0) return null;
  const ips = [...new Set(shared.map((s) => s.ip))];
  const [from, to] = [Math.min(...shared.map((s) => s.from.getTime())), Math.max(...shared.map((s) => s.to.getTime()))].map((t) => momentWords(new Date(t)));
  return (
    <>
      {" "}
      Both used <span className="mono">{visible(few(ips))}</span> while they were one device. Nobody can say which of them had {ips.length > 1 ? "those addresses" : "that address"} {from === to ? `on ${from}` : `between ${from} and ${to}`}.
    </>
  );
}

/** What came of it, right where somebody decided. The button that they pressed is gone, so this has the focus. */
export function SameNews({ deciding: { news, busy, failed, undo } }: { deciding: Deciding }) {
  const box = useRef<HTMLParagraphElement>(null);
  useEffect(() => box.current?.focus(), [news]);
  if (!news) return null;
  return (
    <>
      <p ref={box} className="same__news" role="status" tabIndex={-1}>
        {news.said}{" "}
        {news.undo && (
          <button className="word" type="button" disabled={busy} onClick={() => undo(news.at, news.undo!, "news")}>
            Undo
          </button>
        )}
      </p>
      <SameFailed failed={failed} at={news.at} from="news" />
    </>
  );
}

export function SameFailed({ failed, at, from }: { failed: Deciding["failed"]; at: string; from: From }) {
  if (failed?.at !== at || failed.from !== from) return null;
  const { title, detail } = describeError(failed.error);
  return (
    <p role="alert" className="form__error">
      Nothing was changed. {title}. {visible(detail)}
    </p>
  );
}

/** One of the two, as a plate: solid if it's here, and hollow if it has no address any more. */
function Plate({ ip, mac, vendor, here }: { ip?: string; mac?: string; vendor?: string; here: boolean }) {
  return (
    <span className={here ? "twin__one" : "twin__one twin__one--gone"}>
      <span className="mono">{ip ?? mac ?? "No address"}</span>
      <Untrusted text={vendor ?? "Maker not known"} />
    </span>
  );
}

interface HintProps {
  hint: LikelySame;
  /** What tells the device itself from the other one. */
  own: { ip?: string; mac?: string; vendor?: string };
  deciding: Deciding;
  /** In a list, it's one line. */
  brief?: boolean;
}

/** What joins the two, for the bracket under them. If it's only their name, that's on the page already. */
const joint = ({ eye, sharedIps, listed }: LikelySame): string => eye?.name || few(sharedIps) || listed?.name || listed?.ip || "";

/** That one of the two lists the other as an interface, and where an eye has seen that. */
function Lists({ hint: { listed, other } }: { hint: LikelySame }) {
  if (!listed) return null;
  const { byOther, name, ip } = listed;
  return (
    <>
      {byOther ? <><strong><Untrusted text={called(other)} /></strong> lists this device</> : <>This device lists the other one</>} as an interface of its own
      {name && <>, <strong className="mono"><Untrusted text={name} /></strong></>}. It also lists <strong className="mono">{visible(ip)}</strong>, where an eye has seen that interface.
    </>
  );
}

/** The reasons, the best one first, and what they don't prove. */
function Why({ hint }: { hint: LikelySame }) {
  const { eye, sharedIps, listed, name, atOnce } = hint;
  const [ips, called] = [<strong className="mono">{visible(few(sharedIps))}</strong>, <strong><Untrusted text={name ?? ""} /></strong>];
  const answers = sharedIps.length > 0;
  if (eye) {
    return (
      <>
        <p>
          The eye <strong><Untrusted text={eye.name} /></strong> says that both are network cards of the computer that it runs on.
          {answers && <> They also both answer for {ips}.</>}
          {listed && <> <Lists hint={hint} /></>}
          {name && <> Both call themselves {called}.</>}
        </p>
        <p>Nobody but the eye can tell, and somebody who has broken into it could have it say anything. Only say yes if this is the computer that you've installed it on.</p>
      </>
    );
  }
  if (answers) {
    return (
      <>
        <p>
          Both answer for {ips}, as a computer does that's connected twice to one network, such as by cable and over Wi-Fi.
          {listed && <> <Lists hint={hint} /></>}
          {name && <> They also call themselves {called}.</>}
        </p>
        <p>Somebody who wants to take over an address could be faking just that, so only say yes if you know that it's one. Until then, these addresses count as a conflict, and aren't scanned.</p>
      </>
    );
  }
  if (listed) {
    return (
      <>
        <p>
          <Lists hint={hint} />
          {name && <> Both call themselves {called}.</>}
        </p>
        <p>
          That's so for a router with an address in each network, for example. But only {listed.byOther ? "the other one" : "this device"} says that the interface is its own, and one that somebody has broken into can list any device. Only
          say yes if you know that it's one.
        </p>
      </>
    );
  }
  return (
    <p>
      Both call themselves {called}, {atOnce ? "and both are here at the same time, as a laptop's cable and Wi-Fi are" : "and they haven't been here at the same time, as with a phone that has randomized its address again"}.
      Any device can take that name, so it's no proof. Only say yes if you know that it's one.
    </p>
  );
}

/** The best reason in one sentence. */
function InShort({ hint: { eye, sharedIps, listed, name, other } }: { hint: LikelySame }) {
  if (eye) return <>The eye <Untrusted text={eye.name} /> says that it runs on both, and that's only its word.</>;
  if (sharedIps.length > 0) return <>Both answer for <span className="mono">{visible(few(sharedIps))}</span>, as one does that has two network cards, or somebody who's faking it.</>;
  if (listed) return <>{listed.byOther ? <><Untrusted text={called(other)} /> lists this one</> : "This one lists the other"} as an interface of its own, and that's only its word.</>;
  return <>Both call themselves <Untrusted text={name ?? ""} />, but so could any other device.</>;
}

/** Two that are probably one, why that is, and what it doesn't prove. Nobody but a person decides. */
export function SameHint({ hint, own, deciding, brief = false }: HintProps) {
  const { id, other, otherIp, otherMac, otherVendor } = hint;
  const editor = mayEdit(useSession().session);
  const place = otherIp ?? otherMac;
  // Of two that answer for the same addresses, only one has them.
  const here = (ip?: string) => ip !== undefined || hint.sharedIps.length > 0;
  const link = (
    <Link to={`/device/${encodeURIComponent(other.id)}`}>
      <Untrusted text={called(other)} />
    </Link>
  );
  // It mostly goes by its address if it has no name.
  const which = place && place !== other.name ? <> at <span className="mono">{place}</span></> : null;
  const pair = <span className="visually-hidden">, {visible([own.ip ?? own.mac, place].filter(Boolean).join(" and "))}</span>;
  const [yes, no] = [() => deciding.merge(id, other.id), () => deciding.keepApart(id, other.id)];
  if (brief) {
    return (
      <div className="same same--brief">
        <span className="twin" aria-hidden="true">
          <span className="twin__one" />
          <span className="twin__one" />
        </span>
        <p>
          <strong>Probably the same device as {link}</strong>
          {which}. <InShort hint={hint} />
        </p>
        {editor && (
          <p className="same__do">
            <button className="word same__yes" type="button" disabled={deciding.busy} onClick={yes}>
              Yes, it's one{pair}
            </button>
            <button className="word same__no" type="button" disabled={deciding.busy} onClick={no}>
              No, they're two{pair}
            </button>
          </p>
        )}
        <SameFailed failed={deciding.failed} at={id} from="hint" />
      </div>
    );
  }
  return (
    <section className="same" aria-label="Probably one device">
      <div className="twins">
        <p className="twin">
          <Plate {...own} here={here(own.ip)} />
          <Plate ip={otherIp} mac={otherMac} vendor={otherVendor} here={here(otherIp)} />
        </p>
        {joint(hint) && (
          <p className="twins__joint" aria-hidden="true">
            <Untrusted text={joint(hint)} />
          </p>
        )}
      </div>
      <div className="same__why">
        <p className="same__lead">
          Probably the same device as {link}
          {which}
        </p>
        <Why hint={hint} />
        {editor && (
          <div className="form__buttons">
            <button className="button same__yes" type="button" disabled={deciding.busy} onClick={yes}>
              Yes, it's one device
            </button>
            <button className="button button--quiet same__no" type="button" disabled={deciding.busy} onClick={no}>
              No, they're two
            </button>
          </div>
        )}
        <SameFailed failed={deciding.failed} at={id} from="hint" />
      </div>
    </section>
  );
}

/** The first hint for each device. Of two that are both in a list, only the first one has it. */
export function firstHints(hints: LikelySame[]): Map<string, LikelySame> {
  const first = new Map<string, LikelySame>();
  for (const hint of hints) {
    if (!first.has(hint.id) && first.get(hint.other.id)?.other.id !== hint.id) first.set(hint.id, hint);
  }
  return first;
}

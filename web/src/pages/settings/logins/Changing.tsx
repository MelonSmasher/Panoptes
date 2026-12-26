import { whenWords } from "../../../parts/dates";
import { counted } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { Login, LoginSwitch } from "../data/types";
import "./changing.css";

type Waits = LoginSwitch & { waiting: NonNullable<LoginSwitch["waiting"]> };
const waits = (one: LoginSwitch): one is Waits => one.waiting !== undefined;

/** Right after somebody has entered a new login, every device waits, mostly for the same reason. */
const mostShown = 6;

/** Those that aren't read come first, and then those that the new one was tried on in vain. */
const urgency = ({ waiting }: Waits) => (!waiting.readWithOld ? 0 : waiting.tried ? 1 : 2);

/** How far a new login has come: which switches have taken it, and why the others haven't. Nothing once all of them have. */
export function Changing({ one }: { one: Login }) {
  const inService = one.switches.filter((s) => !s.outOfService);
  const waiting = inService.filter(waits);
  const oldInUse = waiting.some((s) => !s.waiting.oldStopped);
  if (waiting.length === 0) return null;
  const all = inService.length;
  const has = all - waiting.length;
  const sorted = waiting.toSorted((a, b) => urgency(a) - urgency(b));
  // Nobody opens a list for a single line.
  const [first, rest] = waiting.length <= mostShown + 1 ? [sorted, []] : [sorted.slice(0, mostShown), sorted.slice(mostShown)];
  return (
    <section className="changing" aria-label={`The new login of ${one.name}`}>
      <p className="changing__count">
        {has} of {counted(all, "device")} {has === 1 ? "takes" : "take"} the new login.
      </p>
      <div className="changing__plates" aria-hidden="true">
        {inService.map((s) => (
          <span key={s.id} className={waits(s) ? "changing__plate changing__plate--waits" : "changing__plate"} />
        ))}
      </div>
      <p>
        {oldInUse
          ? "Panoptes tries the new login on each device once an hour, and reads it with the old one until that works."
          : "The old login isn't used any more, so these aren't read until the new one works there."}
      </p>
      <Waiting of={first} />
      {rest.length > 0 && (
        <details className="more">
          <summary>{rest.length.toLocaleString("en")} more</summary>
          <Waiting of={rest} />
        </details>
      )}
    </section>
  );
}

const Waiting = ({ of }: { of: Waits[] }) => (
  <ul className="changing__list">
    {of.map((s) => (
      <li key={s.id}>
        <span className="changing__name">
          <Untrusted text={s.name} name />
        </span>
        <span>{s.waiting.readWithOld ? "Read with the old one" : "Not read now"}</span>
        <span className="changing__why">
          <Untrusted text={sentence(s.waiting.why)} />
          {s.waiting.help && <> <Untrusted text={sentence(s.waiting.help)} /></>}
          {s.waiting.tried && ` Tried ${whenWords(s.waiting.tried)}.`}
        </span>
      </li>
    ))}
  </ul>
);

const sentence = (words: string) => (words === "" ? "" : `${words[0]!.toUpperCase()}${words.slice(1)}.`);

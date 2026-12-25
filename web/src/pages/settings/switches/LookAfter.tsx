import { Code, ConnectError } from "@connectrpc/connect";
import { useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useEffect, useRef, useState } from "react";
import { Link, Navigate } from "react-router";
import { TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Section } from "../../../parts/Section";
import { explainFailure } from "../../../parts/useSubmit";
import { list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { gearQuery, partQuery, switchesQuery, useSettingsApi } from "../data/source";
import type { ManagementNetwork, Named, SettingsApi } from "../data/types";
import { careOf, cidrOf, nameFor, networkKey, type Care, type CareGroup, type CareNetwork } from "./care";
import { askedSooner, useReadsGear } from "./GearStates";
import { InOrder, listClass, longList, oneOf, Sentence, ShortLogins, Starts, toStop } from "./Press";
import "./find.css";
import "./care.css";

const place = "/settings/switches/look-after";

/** What was set up by hand, or undefined until all of it is known: half of it would be wrong. Where gear isn't read, there's none. */
function useCare(): (Care & { taken: Named[] }) | undefined {
  const api = useSettingsApi();
  const switches = useQuery(switchesQuery(api)).data;
  const managed = useQuery(partQuery(api, "managementNetworks")).data;
  const network = useQuery(partQuery(api, "network")).data;
  const logins = useQuery(partQuery(api, "logins")).data;
  const reads = useReadsGear();
  const lists = useQueries({ queries: (managed ?? []).map(({ id }) => gearQuery(api, id)) });
  if (!reads || !switches || !managed || !network || !logins || lists.some((l) => l.data === undefined && !l.error)) return undefined;
  const known = new Map(managed.flatMap(({ id }, i) => (lists[i]?.data ? [[id, lists[i].data] as const] : [])));
  return { ...careOf({ switches, managed, lists: known, ranges: network.ranges, logins }), taken: logins.all };
}

const countOf = (groups: CareGroup[]) => groups.reduce((n, g) => n + g.gear.length, 0);

/** The first thing on the page of network gear, as long as there's something to look after. */
export function LookAfterOffer() {
  const n = countOf(useCare()?.groups ?? []);
  if (n === 0) return null;
  const one = n === 1;
  return (
    <section className="care" aria-labelledby="care-title">
      <h2 id="care-title">{one ? "One is set up by hand" : `${n} are set up by hand`}</h2>
      <p>
        Panoptes can look after {one ? "it" : "them"} from now on: follow {one ? "it" : "them"} to a new address, and read what's added later. <strong>Reading doesn't stop for it.</strong>
      </p>
      <Link className="button" to={place}>
        Let Panoptes look after {one ? "it" : `these ${n}`}
      </Link>
    </section>
  );
}

interface Outcome {
  network: CareNetwork;
  /** Once it's there. */
  made?: ManagementNetwork;
  /** What was on the page: which logins are tried, in that order, and which eyes send them. */
  sends?: Sends;
  /** What Panoptes looks after there from now on, but for those in left. */
  gear: Named[];
  /** Those that it couldn't take, because they weren't in the list any more as they were. */
  left?: Named[];
  problem?: string;
  /** Its logins can be guessed, so somebody has to say yes to that first. */
  short?: Named[];
}

/** By their IDs. */
interface Sends {
  logins: string[];
  eyes: string[];
}

type Change = Pick<Outcome, "short" | "problem" | "left">;

/** What the presses so far have shared: the login that each device takes since then. */
interface Shared {
  tried: boolean;
  logins: Map<string, string>;
}

/** Everything that was set up by hand, by login. One press makes what it takes and hands it all over. */
export function LookAfter() {
  const care = useCare();
  const reads = useQuery(partQuery(useSettingsApi(), "readsGear")).data;
  const [outcomes, setOutcomes] = useState<Outcome[]>();
  // What was shown is what's handed over, even if something changes in between. So the form stays while networks that have
  // turned up are looked at, with what went wrong, and only goes once there's nothing left.
  const [shown, setShown] = useState<typeof care>();
  if (!shown && care && care.groups.length > 0) setShown(care);
  if (reads === false) return <Navigate to="/settings/switches" replace />;
  return (
    <Section
      title="Let Panoptes look after them"
      intro={
        <p>
          <Link to="/settings/switches">Back to the network gear</Link>
        </p>
      }
    >
      {outcomes ? <Outcomes outcomes={outcomes} setOutcomes={setOutcomes} /> : care?.groups.length === 0 ? <Nothing care={care} /> : shown ? <Hand care={shown} done={setOutcomes} /> : <p role="status">Looking at what's set up by hand…</p>}
    </Section>
  );
}

function Nothing({ care }: { care: Care }) {
  return (
    <>
      {care.trying.length > 0 ? (
        <Notice title={care.trying.length === 1 ? "One is being tried" : `${care.trying.length} are being tried`}>
          <p>That goes on by itself. Meanwhile, {care.trying.length === 1 ? "it's" : "they're"} read as you've set {care.trying.length === 1 ? "it" : "them"} up. Once a login of the network has worked, Panoptes looks after {care.trying.length === 1 ? "it" : "them"}.</p>
        </Notice>
      ) : (
        <Notice title={care.cannot.length > 0 ? "There's nothing else to look after" : "Panoptes looks after all of them"}>
          <p>{care.cannot.length > 0 ? "The others stay as you've set them up." : "Nothing is set up by hand any more."}</p>
        </Notice>
      )}
      <Fixed title="Being tried" of={care.trying} />
      <Cannot cannot={care.cannot} />
    </>
  );
}

function Hand({ care, done }: { care: Care & { taken: Named[] }; done(outcomes: Outcome[]): void }) {
  const api = useSettingsApi();
  const queries = useQueryClient();
  const [left, setLeft] = useState(new Set<string>());
  // If a press stops halfway, the next one goes on from what that has shared.
  const shared = useRef<Shared>({ tried: false, logins: new Map() });
  const [names, setNames] = useState<Record<string, string>>(() => Object.fromEntries(care.groups.map((g, i) => [g.key, nameOf(care.groups, i, care.taken)])));
  const groups = care.groups.map((g) => ({ ...g, gear: g.gear.filter((x) => !left.has(x.one.id)) })).filter((g) => g.gear.length > 0);
  const n = countOf(groups);
  const networks = [...new Map(groups.flatMap((g) => g.gear.map((x) => [networkKey(x.network), x.network] as const))).values()];
  const fresh = networks.flatMap((x) => ("made" in x ? [] : [x]));
  const waiting = networks.flatMap((x) => ("made" in x && x.waits > 0 ? [x] : []));
  const total = countOf(care.groups);
  const long = total + care.cannot.length > longList;
  const starts = n > 0 && (
    <Starts>
      {networks.map((x) => (
        <Tried key={networkKey(x)} network={x} groups={groups.filter((g) => g.gear.some((y) => networkKey(y.network) === networkKey(x)))} names={names} />
      ))}
      {fresh.length > 0 && (
        <li>
          Panoptes looks for network gear in{" "}
          {fresh.map((x, i) => (
            <Fragment key={networkKey(x)}>
              {i > 0 && (i < fresh.length - 1 ? ", " : " and ")}
              <span className="mono">{visible(x.cidr)}</span>
            </Fragment>
          ))}
          . Once a day, {fresh.length > 1 ? "their eyes ask" : fresh[0]!.eyes.length > 1 ? "its eyes ask" : "its eye asks"} every address there, without a login, whether it takes SNMPv3. {askedSooner} Excluded addresses aren't asked.
        </li>
      )}
      <li>
        <strong>What's there and hasn't answered yet is read by itself as soon as it does</strong>, if it says for sure what it is. So is gear that turns up later.
      </li>
      {waiting.map((x) => (
        <li key={networkKey(x)}>
          In <span className="mono">{visible(cidrOf(x))}</span>, {x.waits === 1 ? "one device waits" : `${x.waits} devices wait`} for you, and {x.waits === 1 ? "goes" : "go"} on waiting.
        </li>
      ))}
      <li>What only says that it's a switch counts as well: it gets a question that's signed with these logins, from which a short passphrase could be guessed.</li>
      <li>Whoever enters something else for one of these logins later changes it for all that take it.</li>
      <li>{toStop}</li>
    </Starts>
  );
  return (
    <div className={long ? "press press--long" : "press"}>
      <h2 className="press__count loud">{total === 1 ? "One is set up by hand" : `${total} are set up by hand`}</h2>
      <div className="care__what">
        <p>If Panoptes looks after them, it follows them to a new address in their network, or asks you if it isn't sure. Their histories stay.</p>
        <p>
          <strong>Reading doesn't stop for it.</strong> Each goes on with the login that it has until one of its network has worked. If none does, nothing changes, and the list says so.
        </p>
      </div>
      {long && starts}
      <Form
        action={n === 0 ? "Tick those that it should look after" : `Let Panoptes look after ${n === 1 ? "this one" : `these ${n}`}`}
        busyAction="Setting it up…"
        disabled={n === 0}
        onInput={(field) => setNames(Object.fromEntries(care.groups.map((g) => [g.key, field(`name ${g.key}`).trim() || names[g.key]!])))}
        submit={async (field) => {
          try {
            done(await handOver(api, groups, networks, (key) => field(`name ${key}`).trim(), shared.current));
          } finally {
            // Even if it stops halfway, what's there by then is there, and the next press goes on from that.
            await queries.invalidateQueries({ queryKey: ["settings"] });
          }
        }}
      >
        {care.groups.map((group) => (
          <fieldset key={group.key} className="press__group">
            <legend>
              {group.login ? <>With the login <Untrusted text={group.login.name} name /></> : group.gear.length > 1 ? "With the same login" : "With a login of its own"}, {group.gear.length}
            </legend>
            {!group.login && group.gear.some((x) => !("made" in x.network)) && (
              <>
                <p>{group.gear.length > 1 ? "Each has its own copy of it. From now on, they share it" : "From now on, it's among the logins"}, so you change it in one place. Nothing about it changes, and nobody has to enter it again.</p>
                <div className="care__name">
                  <TextField label="What to call it" name={`name ${group.key}`} defaultValue={names[group.key]} maxLength={100} required />
                </div>
              </>
            )}
            <ul className={listClass(total)}>
              {group.gear.map(({ one, network, why }) => (
                <li key={one.id}>
                  <label>
                    <input
                      type="checkbox"
                      checked={!left.has(one.id)}
                      onChange={(event) => {
                        const next = new Set(left);
                        if (event.target.checked) next.delete(one.id);
                        else next.add(one.id);
                        setLeft(next);
                      }}
                    />
                    <span className="press-line">
                      <span className="press-line__name"><Untrusted text={one.settings.name} name /></span>
                      <span className="press-line__at mono">{visible(one.settings.address)}</span>
                      <span className="press-line__what">In <span className="mono">{visible(cidrOf(network))}</span></span>
                      {why && <span className="press-line__why"><Sentence text={why} /></span>}
                    </span>
                  </label>
                </li>
              ))}
            </ul>
          </fieldset>
        ))}
        <Fixed title="Being tried" of={care.trying} />
        <Cannot cannot={care.cannot} />
        {!long && starts}
      </Form>
    </div>
  );
}

/** What each of them in one network is tried with, and who sends it. Nobody has to find out later which login went where. */
function Tried({ network, groups, names }: { network: CareNetwork; groups: CareGroup[]; names: Record<string, string> }) {
  const made = "made" in network;
  const logins = made ? network.logins : groups.map((g) => ({ id: g.login?.id ?? g.key, name: g.login?.name ?? names[g.key]! }));
  const here = groups.flatMap((g) => g.gear.filter((x) => networkKey(x.network) === networkKey(network)));
  const known = here.filter((x) => !made || logins.some((l) => l.id === x.one.access!.login?.id)).length;
  const one = here.length === 1;
  return (
    <li>
      In <span className="mono">{visible(cidrOf(network))}</span>, {one ? "this one" : `each of these ${here.length}`} is tried with{" "}
      {logins.length > 1 && known > 0 && <>the login that it has first{known < here.length && ", if the network takes that"}, and then with </>}
      <InOrder of={logins} />, encrypted, from <Untrusted text={oneOf(made ? network.made.eyes : network.eyes)} name />.
    </li>
  );
}

/** Two groups at one place need two names. */
function nameOf(groups: CareGroup[], i: number, taken: Named[]): string {
  const names: { name: string }[] = [...taken];
  for (const [j, group] of groups.entries()) {
    const name = group.login?.name ?? nameFor(group, names);
    if (j === i) return name;
    names.push({ name });
  }
  return "";
}

/**
 * Shares the logins, names the networks, and hands over what's in them, in that order. Each step leaves things so that
 * another press goes on from there. A network that's refused holds none of the others up.
 */
async function handOver(api: SettingsApi, groups: CareGroup[], networks: CareNetwork[], nameOf: (key: string) => string, shared: Shared): Promise<Outcome[]> {
  // An answer can get lost, too. Then a login with the name from here is there already, and those that take it are done.
  // The same goes for what somebody has done in another window.
  const [now, there] = shared.tried ? await Promise.all([api.switches(), api.managementNetworks()]) : [[], []];
  shared.tried = true;
  const logins = new Map<string, string>();
  for (const group of groups) {
    const own = group.gear.filter((x) => !("made" in x.network) && !x.one.access!.login);
    // Somebody can have given it another name there. If all of them take the same one, that's it.
    const theirs = own.map(({ one }) => ({ one, login: now.find((s) => s.id === one.id)?.access?.login }));
    const alike = theirs.every(({ login }) => login && login.id === theirs[0]!.login?.id);
    for (const { one, login } of theirs) if (login && (alike || login.name === nameOf(group.key))) shared.logins.set(one.id, login.id);
    const id = group.login?.id ?? group.gear.map((x) => shared.logins.get(x.one.id)).find(Boolean);
    const missing = own.map((x) => x.one.id).filter((one) => !shared.logins.has(one));
    if (missing.length === 0) {
      if (id) logins.set(group.key, id);
      continue;
    }
    const { id: login } = await api.shareLogin(missing, id ? { loginId: id } : { name: nameOf(group.key) });
    logins.set(group.key, login);
    for (const one of missing) shared.logins.set(one, login);
  }
  const outcomes: Outcome[] = [];
  for (const network of networks) {
    const here = groups.flatMap((g) => g.gear.filter((x) => networkKey(x.network) === networkKey(network)).map((x) => ({ ...x, group: g })));
    const outcome: Outcome = { network, gear: here.map((x) => ({ id: x.one.id, name: x.one.settings.name })) };
    outcomes.push(outcome);
    try {
      if ("made" in network) {
        outcome.made = network.made;
        outcome.sends = { logins: network.logins.map((l) => l.id), eyes: network.made.eyes.map((e) => e.id) };
      } else {
        const settings = { cidr: network.cidr, spaceId: network.space.id, siteId: network.siteId, loginIds: [...new Set(here.map((x) => logins.get(x.group.key)!))], eyeIds: network.eyes.map((e) => e.id) };
        // Only one that sends the same to the same is the one that was on the page: with the same site for what's found there, and
        // with eyes that ask. One from before they did wouldn't get any further.
        const same = (all: ManagementNetwork[]) => all.find((m) => m.asks && m.site.id === settings.siteId && m.space.id === settings.spaceId && m.settings.cidr === settings.cidr && sameSends({ logins: m.settings.loginIds, eyes: m.settings.eyeIds }, { logins: settings.loginIds, eyes: settings.eyeIds }));
        outcome.made =
          same(there) ??
          (await api.createManagementNetwork(settings).catch(async (err: unknown) => {
            // Another window can have named it since the last look.
            const late = same(await api.managementNetworks().catch(() => [])); // what was refused first is what counts
            if (late) return late;
            throw err;
          }));
        outcome.sends = { logins: settings.loginIds, eyes: settings.eyeIds };
      }
      Object.assign(outcome, await give(api, outcome, false));
    } catch (err) {
      outcome.problem = explainFailure(err).message.replace(/\.$/, "");
    }
  }
  return outcomes;
}

/** The logins are tried in their order. Which of the eyes sends them is nobody's choice. */
const sameSends = (a: Sends, b: Sends) => a.logins.join() === b.logins.join() && a.eyes.toSorted().join() === b.eyes.toSorted().join();

/** Hands over what's in one network, or says which logins somebody has to accept first. If somebody was faster, it goes by what there is then. */
async function give(api: SettingsApi, outcome: Outcome, accepted: boolean): Promise<Change> {
  try {
    return await giveOnce(api, outcome, accepted);
  } catch (err) {
    if (ConnectError.from(err).code !== Code.Aborted) throw err;
    return giveOnce(api, outcome, accepted);
  }
}

async function giveOnce(api: SettingsApi, { made, sends, gear }: Outcome, accepted: boolean): Promise<Change> {
  const network = made!;
  const found = await api.gear(network.id);
  if (!found.canRead) return { problem: found.cannotRead };
  // The list is new, so the server can't tell that somebody has pressed for something else than what's in it.
  if (!sameSends({ logins: found.goesOn.logins.map((l) => l.id), eyes: found.goesOn.eyes.map((e) => e.id) }, sends!)) return { short: undefined, problem: "somebody has changed its logins or eyes. Look at it again" };
  const rows = new Map(found.all.flatMap((g) => (g.record ? [[g.record.id, g] as const] : [])));
  const keys = gear.flatMap((g) => rows.get(g.id)?.handOverKey || []);
  // Without a key and without a problem, it's looked after already, or will be without anybody.
  const left = gear.filter(({ id }) => !rows.has(id) || (rows.get(id)!.handOverKey === "" && rows.get(id)!.handOverProblem !== ""));
  if (left.length === gear.length) return { short: undefined, problem: "none of them is in the list any more as it was. Look at it again" };
  if (keys.length > 0 && found.shortLogins.length > 0 && !accepted) return { short: found.shortLogins };
  if (keys.length > 0) await api.readGear(network.id, found.revision, [], [], accepted, keys);
  return { short: undefined, problem: undefined, left };
}

function Outcomes({ outcomes, setOutcomes }: { outcomes: Outcome[]; setOutcomes(outcomes: Outcome[]): void }) {
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => title.current?.focus(), []);
  const waits = outcomes.filter((o) => o.short || o.problem || o.left?.length).length;
  return (
    <>
      <h2 ref={title} className="care__done" tabIndex={-1}>
        {waits === 0 ? "Panoptes looks after them now" : waits < outcomes.length ? "Some of it is done" : "One more thing"}
      </h2>
      {outcomes.map((o) => (
        <OutcomeEntry key={networkKey(o.network)} outcome={o} settle={(change) => setOutcomes(outcomes.map((x) => (x === o ? { ...o, ...change } : x)))} />
      ))}
    </>
  );
}

function OutcomeEntry({ outcome, settle }: { outcome: Outcome; settle(change: Change): void }) {
  const api = useSettingsApi();
  const queries = useQueryClient();
  const { network, made, gear, left = [], problem, short } = outcome;
  const who = <Untrusted text={list(gear.filter((g) => !left.includes(g)).map((g) => g.name))} name />;
  return (
    <section className="care__outcome" aria-label={visible(cidrOf(network))}>
      <h3 className="mono">{visible(cidrOf(network))}</h3>
      {problem ? (
        <p>
          <strong className="entry__alarm">Not looked after:</strong> {who}. <Sentence text={problem} /> Everything goes on being read as before.
        </p>
      ) : short ? (
        <>
          <p>{who}: the network is there, and nothing has the login from it yet.</p>
          <Form
            action="Let Panoptes look after them"
            busyAction="Setting it up…"
            submit={async () => {
              settle(await give(api, outcome, true));
              await queries.invalidateQueries({ queryKey: ["settings"] });
            }}
          >
            <ShortLogins of={short} />
          </Form>
        </>
      ) : (
        <p>{who}. Until one of the network's logins has worked on each, it goes on with its own. They're tried a few at a time, and one after the other if they say that they're the same device. The list says how far each is.</p>
      )}
      {left.length > 0 && (
        <p>
          <strong className="entry__alarm">Not looked after:</strong> <Untrusted text={list(left.map((g) => g.name))} name />. {left.length === 1 ? "It isn't in the list any more as it was, and goes" : "They aren't in the list any more as they were, and go"} on being read as before.
        </p>
      )}
      {made && !short && (
        <p>
          <Link to={`/settings/switches/find/${encodeURIComponent(made.id)}`}>
            See how they're doing<span className="visually-hidden"> in {visible(cidrOf(network))}</span>
          </Link>
        </p>
      )}
    </section>
  );
}

const Cannot = ({ cannot }: { cannot: Care["cannot"] }) => <Fixed title="These stay as they are" of={cannot} />;

/** Some that there's nothing to choose about, each with its reason. */
function Fixed({ title, of }: { title: string; of: Care["cannot"] }) {
  if (of.length === 0) return null;
  return (
    <section className="press__group" aria-label={title}>
      <h3>{title}, {of.length}</h3>
      <ul className="press__list press__list--fixed">
        {of.map(({ one, why }) => (
          <li key={one.id}>
            <span className="press-line">
              <span className="press-line__name"><Untrusted text={one.settings.name} name /></span>
              <span className="press-line__at mono">{visible(one.settings.address)}</span>
              <span className="press-line__what"><Sentence text={why} /></span>
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}

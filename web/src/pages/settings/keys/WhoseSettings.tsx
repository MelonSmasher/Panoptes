import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { dayOf, useWhose, type Account, type ByHand, type Introduced, type Policy, type WhoseSettings as Data } from "../../../api/whose";
import { TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { PersonLink } from "../../../parts/PersonLink";
import { useSettled } from "../../../parts/useSettled";
import { explainFailure } from "../../../parts/useSubmit";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { devicesOf } from "../../search/parts/names";

const queryKey = ["network-signins", "whose-settings"];

/** What administrators say about all sign-ins, so that Panoptes can tell whose the devices are. */
export function WhoseSettings() {
  const api = useWhose();
  const { data, error, refetch } = useQuery({ queryKey, queryFn: ({ signal }) => api.settings(signal), refetchInterval: 60_000 });
  return (
    <Section
      title="Whose devices are"
      intro="Panoptes only calls a device the company's or personal if something says so. This is what it can go by. What you say on a device's own page always counts more."
    >
      {error ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : !data ? (
        <p role="status">Loading what's been said so far…</p>
      ) : data.policies.length === 0 && data.computers === 0 && data.introducedTotal === 0 ? (
        <Notice title="Nobody has signed in yet">
          <p>
            It takes a <Link to="/settings/sign-in-servers">sign-in server</Link> that sends who signs in to the network.
          </p>
        </Notice>
      ) : (
        <>
          <Policies policies={data.policies} />
          <Computers data={data} />
          <IntroducedDevices list={data.introduced} total={data.introducedTotal} />
          <Accounts offered={data.accounts} />
        </>
      )}
    </Section>
  );
}

/** Does something, says so, and asks the server how it stands now. */
function useChange() {
  const cache = useQueryClient();
  const done = useDone();
  return async (what: () => Promise<unknown>, words: string | (() => string)) => {
    await what();
    done(typeof words === "string" ? words : words());
    await cache.invalidateQueries({ queryKey: ["network-signins"] });
  };
}

/** What the server calls all policies that there was no room for. */
const other = "(other)";

const soon = "The devices follow within a few minutes.";

/** What somebody needn't read each time. */
const More = ({ about, children }: { about: string; children: ReactNode }) => (
  <details className="more">
    <summary>{about}</summary>
    <p>{children}</p>
  </details>
);

function Policies({ policies }: { policies: Data["policies"] }) {
  const api = useWhose();
  const change = useChange();
  return (
    <Part
      title="Policies for personal devices"
      intro="Mark the policies that only personal devices use."
    >
      <More about="Which ones to mark">
        If everybody on a device signs in through marked policies, it's personal, and it belongs to whoever signs in. Policies often go by who signs in: one for students may only have their own devices in it, and one for employees has the company's as well, so it can't be marked. With one policy for everything, leave this as it is.
      </More>
      {policies.length === 0 ? (
        <p>No person has signed in yet.</p>
      ) : (
        <Entries>
          {policies.map((p) => (
            <Entry
              key={`${p.serverId} ${p.name}`}
              name={p.name === other ? "Further policies" : p.name || "A policy without a name"}
              actions={p.name === other ? [] : [
                {
                  name: p.personal ? "Remove the mark" : "Mark as personal",
                  panel: (close) => (
                    <Mark
                      policy={p}
                      close={close}
                      save={() => change(() => api.markPolicy(p.serverId, p.name, !p.personal), p.personal ? `That policy doesn't say whose a device is any more. ${soon}` : `Devices that only use that policy are personal now. ${soon}`)}
                    />
                  ),
                },
              ]}
            >
              {p.name === other && <p>A device used more policies in one day than are kept apart. Nobody can tell which ones these were, so whoever used them has no personal device.</p>}
              <p>{p.personal ? <strong>Only for personal devices.</strong> : "Doesn't say whose a device is."}{p.marked && <> {said(p.marked)}</>}</p>
              <p className="entry__aside">
                {p.lastDay ? `${count(p.devices, "device", "devices")} and ${count(p.people, "person", "people")} in the last 90 days, last ${dayOf(p.lastDay)}` : "No device is left that it was used on, but it still counts for the next one"}, through <Untrusted text={p.server} />
              </p>
            </Entry>
          ))}
        </Entries>
      )}
    </Part>
  );
}

/** What marking a policy would change, before somebody does. */
function Mark({ policy: { serverId, name, personal }, close, save }: { policy: Policy; close(): void; save(): Promise<void> }) {
  const api = useWhose();
  const { data, error } = useQuery({ queryKey: ["network-signins", "preview", serverId, name, !personal], queryFn: ({ signal }) => api.previewPolicy(serverId, name, !personal, signal), gcTime: 0 });
  const kinds = data?.kinds.map(({ type, devices }) => `${devices.toLocaleString("en")} ${type ? (devicesOf(type, devices) ?? type) : "of an unknown kind"}`).join(", ");
  return (
    <Form action={personal ? "Remove it" : "Mark it"} busyAction="Saving…" disabled={!data} onCancel={close} submit={async () => { await save(); close(); }}>
      <div className="field">
        <p role="status">
          {error ? (
            "Couldn't work out what that changes."
          ) : !data ? (
            "Working out what that changes…"
          ) : data.devices === 0 ? (
            "That changes no device right now."
          ) : (
            <>
              <strong>{count(data.devices, "device", "devices")}</strong> {personal ? (data.devices === 1 ? "isn't" : "aren't") : data.devices === 1 ? "becomes" : "become"} personal{personal && " any more"}
              {data.kinds.length > 1 && ", most of all"}: {visible(kinds ?? "")}.
            </>
          )}
        </p>
        {!personal && (
          <p className="entry__aside">
            The company's own phones, tablets and PCs that only ever use this policy become personal, too. That goes for PCs that are only joined to Entra ID: they have no account in the domain that would prove whose they are. Say it by hand for those.
          </p>
        )}
      </div>
    </Form>
  );
}

function Computers({ data: { onlyCompanyComputers: only, answered, computers } }: { data: Data }) {
  const api = useWhose();
  const change = useChange();
  const answer = (yes: boolean) => ({
    name: yes ? "Only the company's" : "Others, too",
    run: () => change(() => api.answerComputers(yes), yes ? `Computers of the domain are the company's now. ${soon}` : `A computer of the domain doesn't say whose it is. ${soon}`),
  });
  return (
    <Part title="Computers of the domain" intro="Say whether only the company's computers can join.">
      <Entries>
        <Entry
          name="Are only the company's computers joined to the domain?"
          actions={[...(only === true ? [] : [answer(true)]), ...(only === false ? [] : [answer(false)]), ...(only === undefined ? [] : [{ name: "Undo the answer", run: () => change(() => api.answerComputers(undefined), "Nobody has answered that now.") }])]}
        >
          <p>
            {only === undefined ? "Nobody has answered yet." : <strong>{only ? "Yes, only the company's." : "No, others are, too."}</strong>}
            {answered && <> {said(answered)}</>} {computers > 0 ? `${count(computers, "computer has", "computers have")} signed in so far.` : "No computer has signed in so far."}
          </p>
          <details className="more">
            <summary>How to find out</summary>
            <p>A computer of the domain signs in with an account of its own. That only proves that it's the company's if nobody else's can join. Three things let others in:</p>
            <ul>
              <li>
                By default, anybody with an account may join up to 10 computers. The domain's <code>ms-DS-MachineAccountQuota</code> says how many: with 0, nobody can just like that. <code>Get-ADDomain | Get-ADObject -Properties ms-DS-MachineAccountQuota</code>
              </li>
              <li>Somebody may have the right to add computers to one of its units, whatever that number is.</li>
              <li>Computers that joined before that, and those of other domains that yours trusts, sign in as well.</li>
            </ul>
            <p>If you aren't sure, choose "Others, too".</p>
          </details>
        </Entry>
      </Entries>
    </Part>
  );
}

function IntroducedDevices({ list, total }: { list: Introduced[]; total: number }) {
  const api = useWhose();
  const change = useChange();
  const id = useId();
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (total === 0) return null;
  const here = list.filter((i) => chosen.has(i.device.id));
  const toggle = (device: string) => setChosen((before) => (before.has(device) ? new Set([...before].filter((one) => one !== device)) : new Set([...before, device])));
  async function decide(ours: boolean) {
    setBusy(true);
    setError("");
    try {
      const ids = here.map((i) => i.device.id);
      if (ours) {
        let changed = 0;
        await change(async () => ({ changed } = await api.set(ids, { ownership: "company" })), () => `${count(changed, "device is", "devices are")} the company's now.${changed < ids.length ? ` ${count(ids.length - changed, "stays as it is, because it's hidden or gone", "stay as they are, because they're hidden or gone")}.` : ""}`);
      }
      else await change(() => api.dismiss(ids), `${count(ids.length, "name", "names")} won't be offered again. That says nothing about whose the ${ids.length === 1 ? "device is" : "devices are"}.`);
      setChosen(new Set());
    } catch (err) {
      setError(explainFailure(err).message);
    }
    setBusy(false);
  }
  return (
    <Part
      title="Devices with a computer's name"
      intro="Nobody has checked these names. Look at each before you say that it's the company's."
    >
      <More about="Where they come from">They introduced themselves as computers of the domain, and the sign-in server refused them. Anybody can choose such a name.</More>
      <fieldset className="introduced" aria-describedby={`${id}-count`}>
        <legend className="visually-hidden">Devices with a computer's name</legend>
        <ul className="entries">
          {list.map(({ device, computer, last }) => (
            <li key={device.id} className="introduced__one">
              <label>
                <input type="checkbox" checked={chosen.has(device.id)} disabled={busy} onChange={() => toggle(device.id)} />
                <strong>
                  <Untrusted text={computer} />
                </strong>
                <span className="visually-hidden"> on {visible(device.name || "a device without a name")}</span>
              </label>
              <span>
                <Link to={`/device/${device.id}`}>
                  <Untrusted text={device.name || "A device without a name"} />
                </Link>
                , last <Ago date={last} />
              </span>
            </li>
          ))}
        </ul>
        <p id={`${id}-count`} className="entry__aside">
          {total > list.length ? `The first ${list.length} of ${total.toLocaleString("en")}. The next ones come once you've decided about these.` : `${count(total, "device", "devices")}.`}
        </p>
        <div className="introduced__do">
          <button className="button" type="button" disabled={busy || here.length === 0} onClick={() => void decide(true)}>
            {here.length === 0 ? "They're the company's" : here.length === 1 ? "1 is the company's" : `${here.length} are the company's`}
          </button>
          <button className="button button--quiet" type="button" disabled={busy || here.length === 0} onClick={() => void decide(false)}>
            {here.length === 1 ? "Don't offer this one again" : "Don't offer these again"}
          </button>
        </div>
        {error && (
          <p className="form__error" role="alert">
            <Untrusted text={error} />
          </p>
        )}
      </fieldset>
    </Part>
  );
}

/** Accounts that don't stand for whoever has a device. Any that has signed in can be left out, and those on many devices are offered. */
function Accounts({ offered }: { offered: Account[] }) {
  const api = useWhose();
  const [typed, setTyped] = useState("");
  const search = useSettled(typed.trim(), 300);
  const { data: found, error } = useQuery({ queryKey: ["network-signins", "accounts", search], queryFn: ({ signal }) => api.accounts(search, signal), enabled: search !== "" });
  const accounts = search ? found : offered;
  return (
    <Part
      title="Accounts to leave out"
      intro="Leave out accounts that aren't a person, such as a copier's."
    >
      <More about="What that does">
        A room's, a copier's or the help desk's account says little about whose a device is. Once it's left out, it counts nowhere and isn't named anywhere, and no device that it was on becomes personal by itself. If somebody has a device only for that account, say so on its page.
      </More>
      <TextField label="Find an account" name="account" type="search" autoComplete="off" value={typed} onChange={(event) => setTyped(event.target.value)} />
      {error ? <p role="alert">Couldn't look for accounts.</p> : search && !found ? <p role="status">Looking…</p> : accounts?.length === 0 && <p role="status">{search ? "No account that has signed in is called that." : "None is left out, and none has signed in on more than 10 devices within a week."}</p>}
      {accounts && accounts.length > 0 && (
        <Entries>
          {accounts.map((a) => (
            <OneAccount key={a.id} account={a} />
          ))}
        </Entries>
      )}
    </Part>
  );
}

function OneAccount({ account: { id, name, devices, some, person, decided } }: { account: Account }) {
  const api = useWhose();
  const change = useChange();
  const many = devices > 10;
  const says: ReactNode = person === false ? <strong>Left out.</strong> : person ? <strong>It counts.</strong> : many ? "On more than 10 devices within a week. Nobody has decided yet, so it counts." : "It counts.";
  return (
    <Entry
      name={name}
      title={<PersonLink name={name} />}
      actions={[
        ...(person === false ? [] : [{ name: "Leave it out", run: () => change(() => api.markAccount(id, false), `That account doesn't count any more. ${soon}`) }]),
        // A teacher in many rooms is a person all the same, and needn't be offered again.
        ...(person === false || (person === undefined && many) ? [{ name: "Count it", run: () => change(() => api.markAccount(id, true), `That account counts like any other. ${soon}`) }] : []),
      ]}
    >
      <p>
        {says}
        {decided && <> {said(decided)}</>}
      </p>
      {devices > 0 && (
        <p className="entry__aside">
          On {count(devices, "device", "devices")} in the last week
          {some.length > 0 && ", such as "}
          {some.map((d, i) => (
            <span key={d.id}>
              {i > 0 && ", "}
              <Link to={`/device/${d.id}`}>
                <Untrusted text={d.name || "a device without a name"} />
              </Link>
            </span>
          ))}
        </p>
      )}
    </Entry>
  );
}

const said = ({ by, at }: ByHand) => (
  <>
    <Untrusted text={by || "Somebody"} /> said so <Ago date={at} />.
  </>
);

const count = (n: number, one: string, more: string) => `${n.toLocaleString("en")} ${n === 1 ? one : more}`;

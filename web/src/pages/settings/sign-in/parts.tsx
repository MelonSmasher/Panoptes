// What directories and providers of single sign-on have in common on the page about signing in.

import type { ReactNode } from "react";
import { roleNames, type Role } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { CheckField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { useDone } from "../../../parts/Section";
import { capital, counted, list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useChange } from "../data/source";
import type { GroupRole, OwnDirectory, Preset, SignInDraft, TestStep } from "../data/signIn";

/** What to know before people sign in with Google. */
export const googleCant = "Google can't ask somebody again who they are. So whoever signs in like this can't confirm changes that need that, such as making a key, deleting a device or changing the login of a switch. An administrator needs a password here for those.";

const mostFirst: Record<Role, number> = { admin: 0, member: 1, viewer: 2 };

/** After somebody has replaced the server's key for secrets, and has taken the old one away too early. */
export function SecretLost({ what, on }: { what: string; on: boolean }) {
  return (
    <p className="entry__alarm">
      Its {what} can't be read any more, because the server has another key for secrets now. {on && "Nobody can sign in through it. "}Press Edit, and enter it again.
    </p>
  );
}

/** Which groups give a role, for reading. Those that make administrators come first. */
export function Groups({ groups }: { groups: GroupRole[] }) {
  if (groups.length === 0) return null;
  const barred = groups.filter((g) => g.role === "admin" && !g.administrators);
  const by = groups.filter((g) => !barred.includes(g)).sort((a, b) => mostFirst[a.role] - mostFirst[b.role]);
  return (
    <p>
      {by.length > 0 && (
        <>
          Roles by group: <Untrusted text={list(by.map((g) => `${g.name} (${roleNames[g.role].toLowerCase()})`))} />.{" "}
        </>
      )}
      {barred.length > 0 && (
        <>
          <Untrusted text={list(barred.map((g) => g.name))} /> {barred.length === 1 ? "gives" : "give"} no role until somebody allows that.
        </>
      )}
    </p>
  );
}

export function TurnOff({ directory: { id, settings, people, keys }, close }: { directory: OwnDirectory; close: () => void }) {
  const turnOff = useChange((api, which: string, pauseKeys: boolean) => api.turnOffDirectory(which, pauseKeys));
  const done = useDone();
  // It can't be asked about anybody, so nothing would have keys go on again.
  const provider = settings.kind === "oidc";
  return (
    <Form
      action="Turn off"
      busyAction="Turning off…"
      danger
      onCancel={close}
      submit={async (field) => {
        const pause = field("pauseKeys") === "on";
        await turnOff(id, pause);
        done(`${settings.name} is off.${keys === 0 ? "" : pause ? " The keys of its people pause." : ` ${capital(counted(keys, "key"))} of its people ${keys === 1 ? "goes" : "go"} on working.`}`);
        close();
      }}
    >
      <p>
        {people === 0 ? "Nobody signs in through it." : `${counted(people, "person", "people")} can't sign in any more, and whoever is signed in like that is signed out now.`} The owner always gets in with a password.
      </p>
      {keys > 0 && provider && (
        <p>
          They've made {counted(keys, "key or token", "keys and tokens")} that {keys === 1 ? "works, and goes" : "work, and go"} on for good. To stop somebody's, disable them under People.
        </p>
      )}
      {keys > 0 && !provider && (
        <>
          <p>
            They've made {counted(keys, "key or token", "keys and tokens")} that {keys === 1 ? "works" : "work"}. While the directory is off, nobody asks it who has left, so {keys === 1 ? "it goes" : "they go"} on for good.
          </p>
          <CheckField label={keys === 1 ? "Have it pause" : "Have them pause"} name="pauseKeys" hint="Programs that use them stop. They go on when the directory is on again, and says that whoever made them is still there." />
        </>
      )}
    </Form>
  );
}

export function RemoveDirectory({ directory: { id, settings }, close, then }: { directory: OwnDirectory; close: () => void; /** What else happens. */ then?: ReactNode }) {
  const remove = useChange((api, which: string) => api.removeDirectory(which));
  const done = useDone();
  return (
    <Form
      action={settings.kind === "oidc" ? "Delete the provider" : "Delete the directory"}
      busyAction="Deleting it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(id);
        done(`Deleted ${settings.name}.`);
        close();
      }}
    >
      <p>Its settings are gone then. That only works once nobody is linked to it: give those people a password first, under People.</p>
      {then}
    </Form>
  );
}

/** What another client ID does. Entra ID says that what it calls somebody is only for one client, and Google that it's the same for all. */
function strangers(preset: Preset, people: number): string {
  const they = people === 1 ? "they'd be a stranger" : "they'd all be strangers";
  if (preset === "google") return "Google calls everybody the same with each one, so they stay who they are.";
  return preset === "entra" ? `Entra ID calls everybody something else for each one, so ${they} here, and the accounts that are here now would go on without anybody.` : `If the provider calls everybody something else for each one, ${they} here. Sign in as one of them before you rely on it.`;
}

export function TurnOn({ draft, close }: { draft: SignInDraft; close: () => void }) {
  const grouped = draft.settings.groups.length > 0;
  const turnOn = useChange((api, id: string, revision: number) => api.turnOnDirectory(id, revision));
  const { refresh } = useSession();
  const provider = draft.settings.kind === "oidc";
  const done = useDone();
  return (
    <Form
      action="Turn on"
      busyAction="Turning on…"
      onCancel={close}
      submit={async () => {
        const { settings } = await turnOn(draft.id, draft.revision);
        done(`People can sign in with ${settings.name} now.`, { name: "See who's waiting", to: "/settings/people" });
        close();
        await refresh();
      }}
    >
      {draft.directory ? (
        <p>These settings take the place of the ones that are on. Whoever is signed in stays in.</p>
      ) : (
        <p>
          It appears on the sign-in page. {grouped ? "Whoever is in one of the groups comes in at once. Everybody else" : "Whoever comes for the first time"} waits until you give them a role, under People. Whoever has a password here can switch, under Your account.
        </p>
      )}
      <Groups groups={draft.settings.groups} />
      {draft.otherClient > 0 && draft.settings.kind === "oidc" && (
        <p className="entry__alarm">
          {capital(counted(draft.otherClient, "person signs", "people sign"))} in there with another client ID now. {strangers(draft.settings.preset, draft.otherClient)}
        </p>
      )}
      {draft.loseAdmin > 0 && (
        <p className="entry__alarm">
          {capital(counted(draft.loseAdmin, "administrator"))} {draft.loseAdmin === 1 ? "becomes a viewer" : "become viewers"} right away{draft.youLoseAdmin && (draft.loseAdmin === 1 ? ", and that's you" : ", and so do you")}. The group that made {draft.loseAdmin === 1 ? "them one doesn't" : "them that doesn't"} any more. Their keys and tokens pause until they're administrators again.{grouped && " That goes for whoever is in another group that makes administrators, too: they are one again once they sign in the next time."}
        </p>
      )}
      {draft.byGroup > 0 &&
        (grouped ? (
          <p>
            {capital(counted(draft.byGroup, "person has", "people have"))} their role by group now. Whoever has less by these groups gets that {provider ? "with their next sign-in, which is after 12 hours at the latest" : "within half an hour"}, and whoever is in none of them is out{provider && " then"}. If somebody isn't an administrator any more, their keys and tokens pause.
          </p>
        ) : (
          <p>{capital(counted(draft.byGroup, "person has", "people have"))} their role by group now. {draft.loseAdmin > 0 ? "All others keep" : "They keep"} it, and from then on only an administrator changes it. Whoever {provider ? "was shut out because they were in none of the groups" : "the directory has shut out"} stays out until an administrator enables them.</p>
        ))}
      {grouped && <p>Everybody who's here already, and whose role somebody has chosen, keeps that one. To leave it to their groups, choose "By group" under People.</p>}
      <p className="sign-in__limits">
        {provider
          ? "Panoptes only hears from the provider when somebody signs in. Whoever is shut out there stays signed in here for up to 12 hours, and keys that they've made go on. So when somebody leaves, disable them under People too."
          : "The directory doesn't ask for a second factor. And a stranger who enters wrong passwords can keep somebody from signing in here, and from confirming changes, for as long as they go on."}
      </p>
      {draft.settings.kind === "oidc" && draft.settings.preset === "google" && <p>{googleCant}</p>}
    </Form>
  );
}

const outcomes: Record<TestStep["outcome"], string> = { good: "Works", warning: "Warning", failed: "Doesn't work" };

/** What a test did. Whatever somebody has to look at comes first, and the rest is there for whoever wants to see all of it. */
export function Steps({ steps }: { steps: TestStep[] }) {
  const good = steps.filter((s) => s.outcome === "good");
  const others = [...steps.filter((s) => s.outcome === "failed"), ...steps.filter((s) => s.outcome === "warning")];
  return (
    <>
      {others.length > 0 && <StepList steps={others} />}
      {good.length > 0 && (
        <details className="more">
          <summary>{capital(counted(good.length, "check"))} passed</summary>
          <StepList steps={good} />
        </details>
      )}
    </>
  );
}

function StepList({ steps }: { steps: TestStep[] }) {
  return (
    <ol className="test">
      {/* Two groups can have the same name. */}
      {steps.map(({ name, outcome, text }, i) => (
        <li key={i} className={`test__step test__step--${outcome}`}>
          <p>
            <strong>
              <Untrusted text={name} />
            </strong>{" "}
            <span className="test__outcome">{outcomes[outcome]}</span>
          </p>
          <span>
            <Untrusted text={text} />
          </span>
        </li>
      ))}
    </ol>
  );
}

/** One that's being edited. The key stays while others come and go. */
export type GroupRow = GroupRole & { key: number };

const mostGroups = 30;
const roleChoices: Record<Role, string> = { viewer: "a viewer", member: "an editor", admin: "an administrator" };

/** Each is a sentence: whoever is in this group is that. */
export function GroupRoles({ hint, example, groups, onChange, children }: { hint: ReactNode; example: string; groups: GroupRow[]; onChange(groups: GroupRow[]): void; /** More about these groups, once there's one. */ children?: ReactNode }) {
  const change = (key: number, more: Partial<GroupRow>) => onChange(groups.map((g) => (g.key === key ? { ...g, ...more } : g)));
  return (
    <fieldset className="field choices group-roles">
      <legend>Roles by group</legend>
      <small>
        Whoever is in one of these groups comes in without waiting, and has that role for as long as they are. In several, the highest counts. If you give somebody a role under People, that wins. {hint}
      </small>
      {groups.map((group) => (
        <div className="group-roles__row" key={group.key} role="group" aria-label={group.name || "A new group"}>
          <label>
            <span>Whoever is in</span>
            {/* Another name means another group. */}
            <input className="input" name={`group-${group.key}`} placeholder={example} value={group.name} onChange={(event) => change(group.key, { name: event.target.value, id: undefined })} spellCheck={false} autoCapitalize="off" autoComplete="off" autoFocus={group.name === ""} required />
          </label>
          <label>
            <span>is</span>
            <select className="input" name={`role-${group.key}`} value={group.role} onChange={(event) => change(group.key, { role: event.target.value as Role })}>
              {(Object.keys(roleChoices) as Role[]).map((role) => (
                <option key={role} value={role}>
                  {roleChoices[role]}
                </option>
              ))}
            </select>
          </label>
          <button className="button button--quiet" type="button" onClick={() => onChange(groups.filter((g) => g !== group))}>
            Remove <span className="visually-hidden">{visible(group.name)}</span>
          </button>
          {group.role === "admin" && (
            <CheckField
              label="Allow that"
              name={`administrators-${group.key}`}
              checked={group.administrators}
              onChange={(event) => change(group.key, { administrators: event.target.checked })}
              hint="Whoever manages this group then decides who runs Panoptes, and so does whoever manages a group inside it. Until you allow it, the group gives no role."
            />
          )}
        </div>
      ))}
      {groups.length > 0 && children}
      {groups.length < mostGroups && (
        <button className="button button--quiet" type="button" onClick={() => onChange([...groups, { key: Math.max(-1, ...groups.map((g) => g.key)) + 1, name: "", role: "viewer", administrators: false }])}>
          Add a group
        </button>
      )}
    </fieldset>
  );
}

export const rowsOf = (groups: GroupRole[] = []): GroupRow[] => groups.map((group, key) => ({ ...group, key }));

export const readGroups = (groups: GroupRow[]): GroupRole[] => groups.map(({ id, name, role, administrators }) => ({ id, name: name.trim(), role, administrators: role === "admin" && administrators }));

export function DeleteDraft({ draft, close }: { draft: SignInDraft; close: () => void }) {
  const remove = useChange((api, id: string, revision: number) => api.deleteSignInDraft(id, revision));
  const done = useDone();
  const { name, kind } = draft.settings;
  return (
    <Form
      action="Delete the draft"
      busyAction="Deleting it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(draft.id, draft.revision);
        done(`Deleted ${name}.`);
        close();
      }}
    >
      <p>Its settings and {kind === "oidc" ? "the client's secret" : "the password of its service account"} are gone then. Nobody signs in through it, so nobody loses anything.</p>
    </Form>
  );
}

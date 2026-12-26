import { Code, ConnectError } from "@connectrpc/connect";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { placeOf, roleNames } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { Checks, Choice, NewPasswordField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import type { Action } from "../../../parts/Panels";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { capital, counted, list } from "../../../parts/words";
import { ErrorNotice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { accessQuery, byGroupQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { NewUser, Role, User, UserAccess, WaitingPerson } from "../data/types";
import { Loaded } from "../parts";

/** Who can sign in, and who would like to. */
export function People() {
  const api = useSettingsApi();
  // Both are there before anything shows, or a list would jump away from under an open form.
  const waiting = useQuery(partQuery(api, "waiting"));
  return (
    <Section
      title="People"
      intro="Viewers see everything but the settings. Editors also change what's said about devices. Administrators also have these settings."
      add={{ name: "Add a user", panel: (close) => <AddUser close={close} /> }}
    >
      <Loaded query={partQuery(api, "users")} what="the users">
        {(users) =>
          (waiting.data || waiting.error) && (
            <>
              <Waiting people={waiting.data ?? []} />
              <Everybody users={users} alone={!waiting.data?.length} />
              {!users.some((user) => user.owner) && (
                <p>
                  Nobody is the owner, so any administrator can shut out all others. To name one, run <span className="mono">panoptes owner-password</span> on the server.
                </p>
              )}
            </>
          )
        }
      </Loaded>
    </Section>
  );
}

function Person({ user }: { user: User }) {
  const { session, directories } = useSession();
  const you = user.username === session.username;
  const enable = useChange((api, id: string) => api.enableUser(id));
  const done = useDone();
  const actions: Action[] = user.disabled
    ? [
        // Then it's an administrator who lets them in again, and not the directory.
        ...(user.shutOut ? [{ name: "Disable here too", panel: (close: () => void) => <Disable user={user} close={close} /> }] : []),
        user.paused && !user.link?.issuer.startsWith("ldap:")
          ? { name: "Enable", panel: (close: () => void) => <Enable user={user} close={close} /> }
          : {
              name: "Enable",
              run: async () => {
                await enable(user.id);
                done(canAgain(user));
              },
            },
        { name: "Remove", panel: (close) => <Remove user={user} close={close} /> },
        // Their provider can't go while they're linked to it.
        ...(user.link ? [{ name: "Give a password", panel: (close: () => void) => <GivePassword user={user} close={close} /> }] : []),
      ]
    : [
        { name: "Change role", panel: (close) => <ChangeRole user={user} you={you} close={close} /> },
        ...(you
          ? []
          : [
              user.link
                ? { name: "Give a password", panel: (close: () => void) => <GivePassword user={user} close={close} /> }
                : { name: "Reset password", panel: (close: () => void) => <ResetPassword user={user} close={close} /> },
              { name: "Disable", panel: (close: () => void) => <Disable user={user} close={close} /> },
            ]),
      ];
  return (
    <Entry name={user.username} past={user.disabled} actions={user.owner ? [] : actions}>
      <p>
        {roleNames[user.role]}
        {user.roleByGroup && ", by group"}
        {user.owner && ", and the owner"}
        {user.disabled && !user.shutOut && ", disabled"}
        {you && (
          <>
            . That's you: {user.link ? "see how you sign in" : "change your password"} in <Link to="/settings/account">your account</Link>
          </>
        )}
      </p>
      {user.owner && (
        <p className="entry__aside">
          No other administrator can disable the owner, or change their role or password. To make somebody else the owner, run <span className="mono">panoptes owner-password</span> on the server.
        </p>
      )}
      {user.shutOut && (
        <p className="entry__alarm">
          <Untrusted text={capital(placeOf(user.link?.issuer ?? "", directories))} /> has shut them out. Their keys pause, and they come back when it lets them sign in again.
        </p>
      )}
      {user.link && (
        <p>
          Signs in through <Untrusted text={placeOf(user.link.issuer, directories)} />
        </p>
      )}
      <p className="entry__aside">
        Added <Ago date={user.created} />,{" "}
        {user.lastSignedIn ? (
          <>
            last signed in <Ago date={user.lastSignedIn} />
          </>
        ) : (
          "never signed in"
        )}
      </p>
    </Entry>
  );
}

const canAgain = (user: User) => `${user.username} can sign in again, ${user.link ? "the way they did" : "with the password from"} before.`;

/** For somebody whose keys pause and go on by this, which has to be said before. */
function Enable({ user, close }: { user: User; close: () => void }) {
  const enable = useChange((api, id: string) => api.enableUser(id));
  const done = useDone();
  return (
    <Form
      action="Enable the account"
      busyAction="Enabling it…"
      onCancel={close}
      submit={async () => {
        await enable(user.id);
        done(canAgain(user));
        close();
      }}
    >
      <WhatGoesOn user={user} />
    </Form>
  );
}

/** What pauses, and won't any more: because no directory answers for whoever made it from then on, or because they're an administrator again. */
function WhatGoesOn({ user, admin = false }: { user: User; admin?: boolean }) {
  const api = useSettingsApi();
  return (
    <Loaded query={accessQuery(api, user.id)} what="what they made">
      {({ made }) => {
        const paused = made.filter((one) => one.paused && !!one.takesAdmin === admin);
        if (paused.length === 0) return null;
        const keys = paused.filter((one) => one.kind === "key" || one.kind === "other").length;
        const tokens = paused.length - keys;
        const some = list([...(keys ? [counted(keys, "key")] : []), ...(tokens ? [counted(tokens, "enrollment token")] : [])]);
        return (
          <>
            <p className="entry__alarm">
              {some} {paused.length === 1 ? "goes" : "go"} on working. {paused.length === 1 ? "It pauses" : "They pause"} now, because{" "}
              {admin ? (
                <>
                  <Untrusted text={user.username} /> isn&rsquo;t an administrator any more
                </>
              ) : (
                <>
                  the directory had shut <Untrusted text={user.username} /> out, or hasn&rsquo;t been asked about them
                </>
              )}
              .{" "}
              If nobody should use {paused.length === 1 ? "it" : "them"} any more, revoke {paused.length === 1 ? "it" : "them"} first.
            </p>
            <ul>
              {paused.map((one) => (
                <li key={one.id}>
                  <Untrusted text={capital(nameOf(one))} />
                </li>
              ))}
            </ul>
          </>
        );
      }}
    </Loaded>
  );
}

/** What each role is for, the least first. */
const roles: { value: Role; label: string; hint: string }[] = [
  { value: "viewer", label: roleNames.viewer, hint: "Sees everything but the settings, and changes nothing that others see" },
  { value: "member", label: roleNames.member, hint: "Also says what devices are, dismisses vulnerabilities, and shares and tracks searches" },
  { value: "admin", label: roleNames.admin, hint: "Also changes what's scanned, who hears of it, and who can sign in" },
];

function RoleChoice({ value, onChange }: { value: Role; onChange(role: Role): void }) {
  return <Choice label="Role" name="role" value={value} onChange={(next) => onChange(next as Role)} options={roles} />;
}

const aRole: Record<Role, string> = { viewer: "a viewer", member: "an editor", admin: "an administrator" };

function ChangeRole({ user, you, close }: { user: User; you: boolean; close: () => void }) {
  const api = useSettingsApi();
  const change = useChange((api, id: string, role: Role, revoke: string[]) => api.setUserRole(id, role, revoke));
  const leave = useChange((api, id: string) => api.leaveRoleToGroups(id));
  const { refresh, directories } = useSession();
  const done = useDone();
  const was = user.roleByGroup ? "group" : user.role;
  const [choice, setChoice] = useState<Role | "group">(was);
  const [revoke, setRevoke] = useState<string[]>([]);
  const byGroup = choice === "group" && was !== "group";
  // It says what that means before anybody says yes.
  const groups = useQuery({ ...byGroupQuery(api, user.id), enabled: byGroup });
  const role = choice === "group" ? user.role : choice;
  // Only administrators can make keys and tokens.
  const demoted = user.role === "admin" && role !== "admin";
  return (
    <Form
      action="Change the role"
      busyAction="Changing it…"
      danger={demoted}
      disabled={byGroup && !groups.data}
      onCancel={close}
      submit={async () => {
        if (choice === was) return close();
        if (byGroup) {
          await leave(user.id);
          done(`From now on, their groups decide what ${user.username} is.`);
        } else {
          const left = await change(user.id, role, demoted ? revoke : []);
          done(`${user.username} is ${aRole[role]} now.${demoted ? stillWork(left, you) : ""}`);
        }
        close();
        if (you) await refresh();
      }}
    >
      {user.roleByGroup && choice !== "group" && <p>From here on, they have this role whichever groups they&rsquo;re in.</p>}
      <Choice
        label="Role"
        name="role"
        value={choice}
        onChange={(next) => setChoice(next as Role | "group")}
        options={user.groupsThere || user.roleByGroup ? [...roles, { value: "group", label: "By group", hint: "Whatever their groups there give them, for as long as they're in them" }] : roles}
      />
      {byGroup && (
        <div role="status">
          {groups.isFetching ? (
            <p>Asking the directory about their groups…</p>
          ) : groups.data ? (
            groups.data.atSignIn ? (
              <p>
                Panoptes can&rsquo;t ask <Untrusted text={placeOf(user.link!.issuer, directories)} /> about their groups. So they keep this role until they sign in the next time, which is after 12 hours at the latest. If they&rsquo;re in none of the groups then, or the provider doesn&rsquo;t say, they don&rsquo;t get in.{user.role === "admin" && " If they aren't an administrator any more, their keys and tokens pause."}
              </p>
            ) : groups.data.role ? (
              <p>
                Right now, they&rsquo;re in <Untrusted text={groups.data.group} />, which makes them {aRole[groups.data.role]}. That counts from their next sign-in{groups.data.role === user.role ? "" : ", or within half an hour if it's less than now"}.
                {user.role === "admin" && groups.data.role !== "admin" && " Their keys and tokens pause then, until they're an administrator again."}
              </p>
            ) : (
              <p className="entry__alarm">They&rsquo;re in none of the groups that give a role, so they&rsquo;re out within half an hour, and their keys and tokens pause. Put them in one of the groups first.</p>
            )
          ) : (
            groups.error && <ErrorNotice error={groups.error} onRetry={() => void groups.refetch()} />
          )}
        </div>
      )}
      {role === "admin" && user.role !== "admin" && !!user.takeAdmin && <WhatGoesOn user={user} admin />}
      {demoted && you && <p>That's you. You won't see these settings any more, and only another administrator can give them back.</p>}
      {demoted && !byGroup && <WhatTheyMade user={user} you={you} revoke={revoke} onChange={setRevoke} />}
    </Form>
  );
}

const kinds: Record<UserAccess["kind"], (name: string) => string> = {
  key: (name) => `lookup key ${name}`,
  eye_token: (name) => `token for an eye (${name})`,
  worker_token: (name) => `token for a worker (${name})`,
  other: (name) => name,
};
const nameOf = ({ kind, name }: UserAccess) => kinds[kind](name);

/** What to say about keys and tokens that go on working. */
const stillWork = (made: UserAccess[], you = false, left = made.filter((one) => !one.paused)) => (left.length === 0 ? "" : ` What ${you ? "you" : "they"} made still works: ${left.length > 3 ? counted(left.length, "key or token", "keys and tokens") : list(left.map(nameOf))}.`);

/**
 * The keys and tokens that somebody made, which don't stop working when they leave. None is chosen in
 * advance: a program can be using one right now.
 */
function WhatTheyMade({ user, you = false, revoke, onChange }: { user: User; you?: boolean; revoke: string[]; onChange(ids: string[]): void }) {
  const api = useSettingsApi();
  return (
    <Loaded query={accessQuery(api, user.id)} what="what they made">
      {({ made, servers }) => (
        <>
          {made.length === 0 ? (
            <p>{you ? "You haven't" : "They haven't"} made a key or a token that still works.</p>
          ) : (
            <Checks
              label={`Revoke what ${you ? "you" : "they"} made, for good`}
              name="revoke"
              value={revoke}
              onChange={onChange}
              hint="Whatever you leave goes on working for anybody who has it."
              options={made.map((one) => ({ value: one.id, label: <Untrusted text={capital(nameOf(one))} />, hint: <Used one={one} /> }))}
            />
          )}
          <GoOn servers={servers} you={you} />
        </>
      )}
    </Loaded>
  );
}

/** The servers that somebody added. Their keys belong to them, and end where they're listed. */
const GoOn = ({ servers, you = false }: { servers: string[]; you?: boolean }) =>
  servers.length > 0 && (
    <>
      <p>Servers that {you ? "you" : "they"} added go on reporting:</p>
      <ul>
        {servers.map((name, i) => <li key={i}><Untrusted text={name} /></li>)}
      </ul>
    </>
  );

/** What helps to decide whether something can be revoked. */
function Used({ one: { kind, created, lastUsed, expires, paused } }: { one: UserAccess }) {
  return (
    <span>
      {paused && "Pauses. "}
      {kind !== "key" ? null : lastUsed ? (
        <>
          Last used <Ago date={lastUsed} />,{" "}
        </>
      ) : (
        "Never used, "
      )}
      {kind === "key" ? "made" : "Made"} <Ago date={created} />
      {expires && (
        <>
          , expires <Ago date={expires} />
        </>
      )}
    </span>
  );
}

/** Who can sign in. Below those who wait, it takes a heading, or they'd look as if they were waiting too. */
function Everybody({ users, alone }: { users: User[]; alone: boolean }) {
  const list = (
    <Entries>
      {users.map((user) => (
        <Person key={user.id} user={user} />
      ))}
    </Entries>
  );
  return alone ? list : <Part title="Who can sign in">{list}</Part>;
}

/** People whom the provider knows and nobody here does. They come before everybody else, because they can't do anything until somebody decides. */
function Waiting({ people }: { people: WaitingPerson[] }) {
  if (people.length === 0) return null;
  return (
    <Part title="Waiting to be let in" intro="They signed in through the provider, and nobody here knows them. What they're called is what they chose there.">
      <Entries>
        {people.map((person) => (
          <WaitingEntry key={person.id} person={person} />
        ))}
      </Entries>
    </Part>
  );
}

function WaitingEntry({ person: { id, identity, username, firstSeen, lastSeen } }: { person: WaitingPerson }) {
  const { directories } = useSession();
  const turnAway = useChange((api, id: string) => api.turnAway(id));
  const done = useDone();
  const { issuer, name, email, emailConfirmed } = identity;
  return (
    <Entry
      name={username}
      actions={[
        { name: "Let in", panel: (close) => <LetIn id={id} username={username} close={close} /> },
        {
          name: "Turn away",
          run: async () => {
            await turnAway(id);
            done(`${username} isn't waiting any more. If they sign in again, they wait again.`);
          },
        },
      ]}
    >
      <p>
        {name && <Untrusted text={name} />}
        {name && email && ", "}
        {email && (
          <>
            <Untrusted text={email} />
            {!emailConfirmed && ", an address that nobody has checked"}
          </>
        )}
        {!name && !email && "Gave neither a name nor an address"}
      </p>
      {identity.username !== username && (
        <p className="entry__alarm">
          Look twice: they're called {identity.username ? <Untrusted text={identity.username} /> : "nothing"} there, and somebody here has or had that name.
        </p>
      )}
      <p className="entry__aside">
        From <Untrusted text={placeOf(issuer, directories)} />, {lastSeen.getTime() - firstSeen.getTime() < 60_000 ? "tried" : <>first tried <Ago date={firstSeen} />, and last</>} <Ago date={lastSeen} />
      </p>
    </Entry>
  );
}

function LetIn({ id, username, close }: { id: string; username: string; close: () => void }) {
  const letIn = useChange((api, id: string, role: Role) => api.letIn(id, role));
  const done = useDone();
  const [role, setRole] = useState<Role>("viewer");
  return (
    <Form
      action="Let them in"
      busyAction="Letting them in…"
      onCancel={close}
      submit={async () => {
        await letIn(id, role);
        done(`${username} can sign in now, the same way as before.`);
        close();
      }}
    >
      <RoleChoice value={role} onChange={setRole} />
    </Form>
  );
}

function AddUser({ close }: { close: () => void }) {
  const create = useChange((api, user: NewUser) => api.createUser(user));
  const done = useDone();
  const [role, setRole] = useState<Role>("member");
  return (
    <Form
      action="Add the user"
      busyAction="Adding them…"
      onCancel={close}
      submit={async (field) => {
        const { username } = await create({ username: field("username").trim(), password: field("password"), role });
        done(`${username} can sign in now. Give them the password you chose; they can change it themselves.`);
        close();
      }}
      explain={(err) => {
        const { code } = ConnectError.from(err);
        if (code === Code.AlreadyExists) return { message: "Somebody already has that username.", field: "username" };
        return undefined;
      }}
    >
      <TextField
        label="Username"
        name="username"
        hint="Letters, digits, and any of . _ - @ +"
        maxLength={64}
        spellCheck={false}
        autoCapitalize="off"
        required
        autoFocus
      />
      <NewPasswordField label="Password" name="password" />
      <RoleChoice value={role} onChange={setRole} />
    </Form>
  );
}

function ResetPassword({ user, close }: { user: User; close: () => void }) {
  const reset = useChange((api, id: string, password: string) => api.resetPassword(id, password));
  const done = useDone();
  return (
    <Form
      action="Reset the password"
      busyAction="Resetting it…"
      onCancel={close}
      submit={async (field) => {
        await reset(user.id, field("password"));
        done(`${user.username} has a new password, and is signed out everywhere. Give it to them.`);
        close();
      }}
    >
      <NewPasswordField label={"New password"} name="password" autoFocus />
    </Form>
  );
}

function GivePassword({ user, close }: { user: User; close: () => void }) {
  const { directories } = useSession();
  const remove = useChange((api, id: string, password: string, role?: Role) => (role ? api.removeLink(id, password, role) : api.removeLink(id, password)));
  const done = useDone();
  const [role, setRole] = useState(user.role);
  return (
    <Form
      action="Give them this password"
      busyAction="Changing it…"
      danger
      onCancel={close}
      submit={async (field) => {
        await remove(user.id, field("password"), user.roleByGroup ? role : undefined);
        done(user.disabled ? `${user.username} stays disabled. Once somebody enables them, they sign in with this password.` : `${user.username} signs in with a password now, and is signed out everywhere. Give it to them.`);
        close();
      }}
    >
      <p>
        After this, <Untrusted text={user.username} /> can't sign in through <Untrusted text={placeOf(user.link!.issuer, directories)} /> any more. They keep {user.roleByGroup ? "" : "their role, "}their username and all they made.{user.disabled && " They stay disabled."}
      </p>
      {user.roleByGroup && (
        <>
          <p>Their role came from a group, and no group counts for them after this. Choose the one that they have from now on.</p>
          <RoleChoice value={role} onChange={setRole} />
          {role === "admin" && !!user.takeAdmin && !user.disabled && <WhatGoesOn user={user} admin />}
        </>
      )}
      {/* Whatever a disabled person has made only goes on once they're enabled, and that says so. */}
      {user.paused && !user.disabled && <WhatGoesOn user={user} />}
      <NewPasswordField label="New password" name="password" />
    </Form>
  );
}

function Disable({ user, close }: { user: User; close: () => void }) {
  const disable = useChange((api, id: string, revoke: string[]) => api.disableUser(id, revoke));
  const done = useDone();
  const [revoke, setRevoke] = useState<string[]>([]);
  return (
    <Form
      action="Disable the account"
      busyAction="Disabling it…"
      danger
      onCancel={close}
      submit={async () => {
        const left = await disable(user.id, revoke);
        done(`${user.username} can't sign in any more.${stillWork(left)}`);
        close();
      }}
    >
      <p>
        <Untrusted text={user.username} /> is signed out right away, and can't sign in until somebody enables the account
        again.
      </p>
      <WhatTheyMade user={user} revoke={revoke} onChange={setRevoke} />
    </Form>
  );
}

function Remove({ user, close }: { user: User; close: () => void }) {
  const api = useSettingsApi();
  const { directories } = useSession();
  const remove = useChange((api, id: string) => api.removeUser(id));
  const done = useDone();
  // It says what stops working before anybody says yes.
  const made = useQuery(accessQuery(api, user.id));
  return (
    <Form
      action="Remove the user"
      busyAction="Removing them…"
      danger
      disabled={!made.data}
      onCancel={close}
      submit={async () => {
        const gone = made.data?.made.length ?? 0;
        await remove(user.id);
        done(`${user.username} is removed.${gone > 0 ? ` Revoked with them: ${counted(gone, "key or token", "keys and tokens")}.` : ""}`);
        close();
      }}
    >
      <p><Untrusted text={user.username} /> goes off this list for good.</p>
      {user.link && <p>They can come back as long as <Untrusted text={placeOf(user.link.issuer, directories)} /> lets them sign in.</p>}
      <Loaded query={accessQuery(api, user.id)} what="what they made">
        {({ made, servers }) => (
          <>
            {made.length > 0 && (
              <>
                <p className="entry__alarm">These keys and tokens stop working for good:</p>
                <ul>
                  {made.map((one) => (
                    <li key={one.id}>
                      <Untrusted text={capital(nameOf(one))} />. <Used one={one} />
                    </li>
                  ))}
                </ul>
              </>
            )}
            <GoOn servers={servers} />
          </>
        )}
      </Loaded>
    </Form>
  );
}

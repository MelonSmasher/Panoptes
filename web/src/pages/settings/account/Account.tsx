import { Code, ConnectError } from "@connectrpc/connect";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import { hostOf, placeOf, type Directory } from "../../../auth/auth";
import { resultWords } from "../../../auth/results";
import { useSession } from "../../../auth/SessionGate";
import { dayWords } from "../../../parts/dates";
import { NewPasswordField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Section, useDone } from "../../../parts/Section";
import { FactList } from "../../../parts/Table";
import { useServices } from "../../../services";
import { ErrorNotice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";

/** What everyone can change about how they sign in. */
export function Account() {
  const { session, signOut, signOutEverywhere } = useSession();
  const leaving = useMutation({ mutationFn: signOut });
  const leavingAll = useMutation({ mutationFn: signOutEverywhere });
  const [params] = useSearchParams();
  const result = params.get("result");
  return (
    <Section
      title="Your account"
      intro={
        <>
          You're signed in as <Untrusted text={session.username} />,{" "}
          {{ viewer: "a viewer", member: "an editor", admin: session.owner ? "an administrator and the owner" : "an administrator" }[session.role]} of <Untrusted text={session.organization} />.
        </>
      }
    >
      {/* Whoever comes back from the provider has one question to answer, and nothing else to do. */}
      {!session.link && result !== "link" && <ChangePassword />}
      <Linking result={result} />
      <div>
        <button className="word" type="button" disabled={leaving.isPending} onClick={() => leaving.mutate()}>
          {leaving.isError ? "Sign out failed, try again" : "Sign out"}
        </button>
      </div>
      <div>
        <button className="word" type="button" disabled={leavingAll.isPending} onClick={() => leavingAll.mutate()}>
          {leavingAll.isError ? "Sign out everywhere failed, try again" : "Sign out everywhere"}
        </button>
        <p className="entry__aside">Ends your sessions in all browsers, in this one too. Do it if you left one open, or if somebody else may be using yours.</p>
      </div>
    </Section>
  );
}

/** Signing in through a provider: how it is, or how to get there. */
function Linking({ result }: { result: string | null }) {
  const { session, provider, directories } = useSession();
  if (session.link) {
    return (
      <p>
        You sign in through <Untrusted text={session.link.issuer.startsWith("ldap:") ? placeOf(session.link.issuer, directories) : (provider ?? hostOf(session.link.issuer))} /> since {dayWords(session.link.since)}, and have no password here. An administrator can give you one again.
      </p>
    );
  }
  if (result === "link") return <Confirm />;
  return (
    <>
      {result && (
        <p className="entry__alarm" role="status">
          <Untrusted text={resultWords(result, provider)} />
        </p>
      )}
      {session.owner && (provider || directories.length > 0) && <p>As the owner, you keep your password: it works even if <Untrusted text={provider ?? directories[0]!.name} /> doesn't.</p>}
      {!session.owner && provider && <LinkAccount provider={provider} />}
      {!session.owner && directories.map((d) => <LinkToDirectory key={d.id} directory={d} />)}
    </>
  );
}

function LinkAccount({ provider }: { provider: string }) {
  const { auth, leave } = useServices();
  const [open, setOpen] = useState(false);
  if (!open) {
    return (
      <div>
        <button className="word" type="button" aria-expanded={false} onClick={() => setOpen(true)}>
          Sign in with <Untrusted text={provider} /> instead
        </button>
      </div>
    );
  }
  return (
    <div className="panel">
      <h2>
        Sign in with <Untrusted text={provider} /> instead
      </h2>
      <Form
        action="Go there and sign in"
        busyAction="Going there…"
        onCancel={() => setOpen(false)}
        submit={async (field) => leave(await auth.startLink(field("password")))}
        explain={wrongPassword("password")}
      >
        <p>
          You sign in there once, and confirm here that it's you. After that your password is gone, and <Untrusted text={provider} /> is the only way in.
        </p>
        <TextField label="Your password" name="password" type="password" autoComplete="current-password" required autoFocus />
      </Form>
    </div>
  );
}

/** Whoever has an account in the directory types it here, and is asked whether that's them. */
function LinkToDirectory({ directory: { id, name } }: { directory: Directory }) {
  const { auth } = useServices();
  const [, setParams] = useSearchParams();
  const [open, setOpen] = useState(false);
  if (!open) {
    return (
      <div>
        <button className="word" type="button" aria-expanded={false} onClick={() => setOpen(true)}>
          Sign in with <Untrusted text={name} /> instead
        </button>
      </div>
    );
  }
  return (
    <div className="panel">
      <h2>
        Sign in with <Untrusted text={name} /> instead
      </h2>
      <Form
        action="Look me up there"
        busyAction="Looking…"
        onCancel={() => setOpen(false)}
        submit={async (field) => {
          const result = await auth.startDirectoryLink(field("current"), id, field("username"), field("password"));
          setParams({ result }, { replace: true });
        }}
        explain={(err) =>
          ConnectError.from(err).code === Code.Unauthenticated
            ? { message: `${name} doesn't let you in: the username or the password is wrong, or the account can't sign in right now.`, field: "password", empty: true }
            : wrongPassword("current")(err)
        }
      >
        <p>
          After that, the password that you have here is gone, and <Untrusted text={name} /> is the only way in.
        </p>
        <TextField label="Your password here" name="current" type="password" autoComplete="current-password" required autoFocus />
        <TextField label={`Your username in ${name}`} name="username" autoComplete="off" autoCapitalize="off" spellCheck={false} required />
        <TextField label={`Your password in ${name}`} name="password" type="password" autoComplete="off" required />
      </Form>
    </div>
  );
}

const wrongPassword = (field: string) => (err: unknown) =>
  ConnectError.from(err).code === Code.PermissionDenied ? { message: "That isn't your current password.", field, empty: true } : undefined;

/** Asks whoever came back from the provider whether that's them. Whoever is that there is this user here from then on. */
function Confirm() {
  const { auth } = useServices();
  const { session, refresh, directories } = useSession();
  const [, setParams] = useSearchParams();
  const done = useDone();
  const { data: identity, error, isPending, refetch } = useQuery({ queryKey: ["pending link"], queryFn: async ({ signal }) => (await auth.pendingLink(signal)) ?? null, staleTime: Infinity, gcTime: 0 });
  const leave = () => setParams({}, { replace: true });
  if (error) return <ErrorNotice error={error} onRetry={() => void refetch()} />;
  if (isPending) return <p role="status">Asking who that was…</p>;
  if (!identity) {
    return (
      <p className="entry__alarm" role="status">
        There's nothing to confirm any more. It has to be done within ten minutes. <Link to="/settings/account">Start again</Link>
      </p>
    );
  }
  const { issuer, username, name, email, emailConfirmed } = identity;
  return (
    <div className="panel">
      <h2>Is this you?</h2>
      <Form
        action="Yes, link my account"
        busyAction="Linking it…"
        danger
        cancel="No, that's somebody else"
        onCancel={() => void auth.cancelLink().finally(leave)}
        submit={async () => {
          await auth.confirmLink();
          await refresh();
          leave();
          done(`From now on, you sign in through ${placeOf(issuer, directories)}. Your password is gone.`);
        }}
      >
        <FactList
          facts={[
            ["At", <Untrusted text={placeOf(issuer, directories)} />],
            ...(username ? [["Username", <Untrusted text={username} />] as [string, ReactNode]] : []),
            ...(name ? [["Name", <Untrusted text={name} />] as [string, ReactNode]] : []),
            ...(email
              ? [
                  [
                    "E-mail",
                    <>
                      <Untrusted text={email} />
                      {!emailConfirmed && ", which nobody there has checked"}
                    </>,
                  ] as [string, ReactNode],
                ]
              : []),
          ]}
        />
        <p>
          Whoever is that there is <strong><Untrusted text={session.username} /></strong> here from now on. Your password is gone after this, and you're signed out everywhere else. Here, it lasts 12 hours.
        </p>
      </Form>
    </div>
  );
}

function ChangePassword() {
  const { auth } = useServices();
  const { username } = useSession().session;
  const done = useDone();
  const [times, setTimes] = useState(0);
  return (
    <div className="panel">
      <h2>Change your password</h2>
      <Form
        key={times} // a new form after each change, so that no password stays in it
        action="Change the password"
        busyAction="Changing it…"
        submit={async (field) => {
          await auth.changePassword(field("current"), field("next"));
          setTimes(times + 1);
          done("Your password is changed. Anywhere else you were signed in, you'll have to sign in again.");
        }}
        explain={wrongPassword("current")}
      >
        {/* Password managers want to know whose it is. */}
        <input type="text" name="username" autoComplete="username" value={username} readOnly hidden />
        <TextField label="Current password" name="current" type="password" autoComplete="current-password" required />
        <NewPasswordField label="New password" name="next" />
      </Form>
    </div>
  );
}

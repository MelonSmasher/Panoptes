import { Code, ConnectError } from "@connectrpc/connect";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { here } from "../base";
import { Choice, TextField } from "../parts/fields";
import { explainFailure, Mistake } from "../parts/useSubmit";
import { useServices } from "../services";
import { useTitle } from "../shell/useTitle";
import { Untrusted } from "../text/Untrusted";
import type { Directory, Session } from "./auth";
import { EntryForm } from "./EntryForm";
import { resultWords } from "./results";
import { goingTo } from "./returning";

interface Props {
  /** Set when a session ended while it was in use. */
  expired: boolean;
  /** What the provider of single sign-on is called, if there's one. */
  provider?: string;
  /** Where people have a name and a password that also count here. */
  directories?: Directory[];
  onSignIn: (session: Session) => void;
}

/** Which of the directories somebody has signed in with here before, or that it was a password of ours. */
const lastWay = "panoptes.sign-in-with";
const ours = "panoptes";

/**
 * The way that worked here last. On a new browser there's none, and none is chosen in advance: a password would go where
 * it doesn't belong, and count there as a wrong one.
 */
function remembered(directories: Directory[]): string | undefined {
  if (directories.length === 0) return ours;
  const last = localStorage.getItem(lastWay);
  return last === ours || directories.some((d) => d.id === last) ? (last ?? undefined) : undefined;
}

export function SignIn({ expired, provider, directories = [], onSignIn }: Props) {
  const { auth, sample } = useServices();
  // It's outside of the router, because whoever isn't signed in is at no page.
  const { pathname, search } = here();
  const result = new URLSearchParams(search).get("result");
  const back = result !== null && (pathname === "/sign-in" || pathname === "/settings/account");
  const [before] = useState(() => remembered(directories));
  const [way, setWay] = useState(before);
  const directory = directories.find((d) => d.id === way);
  useTitle("Sign in");
  return (
    <EntryForm
      title="Sign in"
      intro={
        <>
          {back ? (
            <p role="status">
              <Untrusted text={resultWords(result, provider)} />
            </p>
          ) : (
            expired && <p role="status">Your session ended. Sign in to go back to where you were.</p>
          )}
          {sample && (
            <p>
              This build shows made-up devices. Any name and password will do. As “new”, you see an installation that has nothing yet.
            </p>
          )}
        </>
      }
      other={provider && <Through provider={provider} />}
      action={way === undefined ? undefined : directory ? `Sign in with ${directory.name}` : provider || directories.length > 0 ? "Sign in with the password" : "Sign in"}
      busyAction="Signing in…"
      submit={async (field) => {
        const session = directory ? await auth.signInWithDirectory(directory.id, field("username"), field("password")) : await auth.signIn(field("username"), field("password"));
        if (typeof session === "string") throw new Mistake(resultWords(session, directory?.name));
        if (directories.length > 0 && way) localStorage.setItem(lastWay, way);
        return session;
      }}
      explain={(err) =>
        ConnectError.from(err).code === Code.Unauthenticated
          ? { message: directory ? `${directory.name} doesn't let you in: the username or the password is wrong, or the account can't sign in right now.` : "That username and password don't match.", field: "password", empty: true }
          : undefined
      }
      onSignIn={onSignIn}
    >
      {directories.length > 0 && (
        <Choice
          label="Your name and password from"
          name="way"
          hint={way === undefined ? "Your password only goes where you choose." : undefined}
          value={way}
          onChange={setWay}
          options={[...directories.map(({ id, name }) => ({ value: id, label: name })), { value: ours, label: "Panoptes account" }]}
        />
      )}
      {way !== undefined && (
        <>
          {/* Whoever goes through the ways with the arrow keys would lose the focus after the first one. */}
          <TextField label="Username" name="username" autoComplete="username" autoCapitalize="off" spellCheck={false} required autoFocus={!provider && before !== undefined} />
          <TextField label="Password" name="password" type="password" autoComplete="current-password" required />
        </>
      )}
    </EntryForm>
  );
}

/** The way in through the provider. */
function Through({ provider }: { provider: string }) {
  const { auth, leave } = useServices();
  const { mutate, isPending, isSuccess, error } = useMutation({
    mutationFn: () => {
      const { pathname, search } = here();
      return auth.startSignIn(goingTo(pathname + search));
    },
    onSuccess: (url) => leave(url),
  });
  return (
    <section className="signin__through" aria-label="Single sign-on">
      <button className="button" type="button" disabled={isPending || isSuccess} onClick={() => mutate()} autoFocus>
        <span>
          Sign in with <Untrusted text={provider} />
        </span>
      </button>
      {error && (
        <p className="form__error" role="alert">
          <Untrusted text={explainFailure(error).message} />
        </p>
      )}
      <h2>Or with a password</h2>
    </section>
  );
}

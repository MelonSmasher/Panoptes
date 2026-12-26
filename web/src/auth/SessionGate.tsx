import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { ErrorNotice } from "../shell/Notice";
import { useServices } from "../services";
import type { Directory, Session, SessionState } from "./auth";
import { SetUp } from "./SetUp";
import { SignIn } from "./SignIn";

interface SignedIn {
  session: Session;
  /** What the provider of single sign-on is called, if there's one. */
  provider?: string;
  /** The directories that are on. */
  directories: Directory[];
  /** Another version runs than the one that these pages came from. */
  outdated: boolean;
  signOut(): Promise<void>;
  /** Ends all of the user's sessions, this one too. */
  signOutEverywhere(): Promise<void>;
  /** Asks again who's signed in, and what they may do. */
  refresh(): Promise<void>;
}

const SessionContext = createContext<SignedIn | null>(null);

export function useSession(): SignedIn {
  const signedIn = useContext(SessionContext);
  if (!signedIn) throw new Error("useSession needs a SessionGate around it");
  return signedIn;
}

const sessionKey = ["session"];

/**
 * Shows its children to people who are signed in, and the sign-in form to everyone else. A new
 * installation gets the form that creates its first user. The address stays the same, so signing
 * in leads to the page that was asked for.
 */
export function SessionGate({ children }: { children: ReactNode }) {
  const { auth, onSessionEnd } = useServices();
  const queries = useQueryClient();
  const [expired, setExpired] = useState(false);
  const { data: state, error, refetch } = useQuery({
    queryKey: sessionKey,
    queryFn: ({ signal }) => auth.state(signal),
    // Somebody can get another role while they're here. Coming back to the page asks again.
    staleTime: 60_000,
    gcTime: Infinity,
  });

  const running = state?.session?.version?.name;
  const [loaded, setLoaded] = useState(running);
  if (running && !loaded) setLoaded(running);

  const remember = useCallback(
    (session: Session | null) =>
      queries.setQueryData<SessionState>(sessionKey, (before) => ({ provider: before?.provider, directories: before?.directories, session, setupNeeded: false })),
    [queries],
  );

  const enter = useCallback(
    (session: Session) => {
      setExpired(false);
      remember(session);
    },
    [remember],
  );

  // What one person looked up isn't for the next one to see.
  const leave = useCallback(() => {
    queries.removeQueries({ predicate: (query) => query.queryKey[0] !== sessionKey[0] });
    remember(null);
  }, [queries, remember]);

  useEffect(
    () =>
      onSessionEnd(() => {
        // Without a session, this is about a wrong password.
        if (!queries.getQueryData<SessionState>(sessionKey)?.session) return;
        setExpired(true);
        leave();
      }),
    [onSessionEnd, queries, leave],
  );

  if (state?.session) {
    const { session } = state;
    const signOut = async () => {
      await auth.signOut();
      leave();
    };
    const signOutEverywhere = async () => {
      await auth.signOutEverywhere();
      leave();
    };
    const refresh = async () => void (await refetch());
    // Somebody else can have signed in on another tab. What the one before had on the page isn't for them, such as a new key.
    return <SessionContext key={session.username} value={{ session, provider: state.provider, directories: state.directories ?? [], outdated: running !== loaded, signOut, signOutEverywhere, refresh }}>{children}</SessionContext>;
  }
  if (state?.setupNeeded) return <SetUp onSignIn={enter} />;
  if (state) return <SignIn expired={expired} provider={state.provider} directories={state.directories} onSignIn={enter} />;
  if (error) {
    return (
      <main className="lone">
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      </main>
    );
  }
  return null;
}

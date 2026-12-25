import { useEffect, useRef, useState, type ReactNode } from "react";
import { useMutation } from "@tanstack/react-query";
import { explainFailure } from "../parts/useSubmit";
import { useServices } from "../services";
import { Untrusted } from "../text/Untrusted";
import { resultWords } from "./results";
import { useTrips, type Trip } from "./trips";

interface Props {
  /** What it's called. */
  provider: string;
  /** What's here once they're back, such as "the key is created". */
  then: string;
  /** Asks the server where to send the window that has this ID. */
  begin(id: string): Promise<string>;
  /** Hears of every window that's back. ours is true if it's the one from here. Returns true if there's nothing left to do. */
  onTrip(trip: Trip, ours: boolean): boolean;
  /** What to say instead of offering another try, for results that would only come again. */
  stuck?: Record<string, ReactNode>;
}

/** Has somebody sign in at a provider, in a window of its own, so that they don't lose what they were doing. */
export function Away({ provider, then, begin, onTrip, stuck = {} }: Props) {
  const { beside } = useServices();
  const [id] = useState(() => Math.random().toString(36).slice(2));
  const [result, setResult] = useState<string>();
  const { mutate, isPending, isSuccess, data: address, error } = useMutation({ mutationFn: () => beside(() => begin(id), { id, provider }) });
  const button = useRef<HTMLButtonElement>(null);
  useEffect(() => button.current?.focus(), [result, error]);
  useTrips((trip) => {
    // One that nobody can tell from others could be another tab's. This one goes on waiting, and can be opened again.
    if (!onTrip(trip, trip.id === id) && trip.id === id) setResult(trip.result);
  });
  const go = () => {
    setResult(undefined);
    mutate();
  };
  const waits = isSuccess && result === undefined;
  const noWay = result !== undefined && Object.hasOwn(stuck, result) ? stuck[result] : undefined;
  return (
    <div className="confirming__there">
      {(result !== undefined || error) && (
        <p className="form__error" role="alert">
          <Untrusted text={result !== undefined ? resultWords(result, provider) : explainFailure(error).message} />
        </p>
      )}
      {noWay !== undefined ? (
        noWay
      ) : waits ? (
        <>
          <p role="status">
            {address ? (
              <>
                Your browser didn't open a window.{" "}
                <a href={address} target="_blank" rel="noopener">
                  Go to <Untrusted text={provider} />
                </a>
                . After that, {then} here.
              </>
            ) : (
              <>
                Sign in at <Untrusted text={provider} />, in the other window. After that, {then} here.
              </>
            )}
          </p>
          <button className="word" type="button" onClick={go}>
            Open it again
          </button>
        </>
      ) : (
        <>
          <button ref={button} className="button" type="button" disabled={isPending} onClick={go}>
            <span>
              Sign in at <Untrusted text={provider} />
            </span>
          </button>
          <p className="quiet">That's in a window of its own. After that, {then} here.</p>
        </>
      )}
    </div>
  );
}

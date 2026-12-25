import { useEffect } from "react";
import { Notice } from "../shell/Notice";
import { Ocellus } from "../shell/Ocellus";
import { useTitle } from "../shell/useTitle";
import { resultWords } from "./results";
import { tellOf, type Trip } from "./trips";

/** What the window shows that somebody confirmed in who they are. It closes by itself, if the browser lets it. */
export function CameBack({ trip }: { trip: Trip }) {
  const done = trip.result === "confirmed";
  // How a test went is said where it began, whether it was good or not.
  const tested = trip.result === "tested";
  const title = tested ? "The test is over" : done ? "Thank you, that's you" : "That didn't work";
  useTitle(title);
  useEffect(() => {
    tellOf(trip);
    window.close();
  }, [trip]);
  return (
    <main className="lone">
      <p className="lone__home">
        <Ocellus size={26} />
        <span className="loud">Panoptes</span>
      </p>
      <Notice heading="h1" title={title}>
        <p>{tested ? "Panoptes shows what came of it in the window that you came from. You can close this one." : done ? "Panoptes goes on in the window that you came from. You can close this one." : `${resultWords(trip.result, trip.provider)} You can close this window.`}</p>
      </Notice>
    </main>
  );
}

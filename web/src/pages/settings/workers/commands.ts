// What to type on the host of a worker. On the host of the central services, that's in the directory of the source, whose
// compose.yaml has a worker too, and upgrade.sh upgrades it with the rest. On any other, it's in the directory that getFiles
// makes: it has enrichment.yaml. Those two and cmd/panoptes-worker say what the commands take.

import { shellArgument, usualServer } from "../eyes/commands";

/** Where a worker runs: next to the central services, or on a host of its own. */
export type Place = "central" | "other";

const compose = (place: Place) => `docker compose -f ${place === "central" ? "deploy/compose/compose.yaml" : "enrichment.yaml"}`;

interface Enrolling {
  serverUrl: string;
  secret: string;
  /** Gives up the keys that it has on this host. */
  replace: boolean;
}

export function enrollCommand(place: Place, { serverUrl, secret, replace }: Enrolling): string {
  return [
    `echo ${shellArgument(secret)} | ${compose(place)} run --rm -T worker enroll`,
    `--server ${shellArgument(serverUrl || usualServer)} --token -${replace ? " --replace" : ""}`,
  ].join(" \\\n  ");
}

/** A running one would write its old keys over the new ones, so enrolling refuses to go on then. It names the worker, or everything else would stop too. */
export const stopCommand = (place: Place) => `${compose(place)} --profile worker stop worker`;

export const startCommand = (place: Place) => (place === "central" ? `deploy/compose/setup.sh --worker && ${compose(place)} up -d --wait` : `${compose(place)} --profile worker up -d`);

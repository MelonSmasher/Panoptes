// What to type on the host of a worker, in the directory that the bake target eye-host in
// deploy/images makes: it has enrichment.yaml. That and cmd/panoptes-worker say what the commands
// take.

import { shellArgument, usualServer } from "../eyes/commands";

const compose = "docker compose -f enrichment.yaml";

interface Enrolling {
  serverUrl: string;
  secret: string;
  /** Gives up the keys that it has on this host. */
  replace: boolean;
}

export function enrollCommand({ serverUrl, secret, replace }: Enrolling): string {
  return [
    `${compose} run --rm worker enroll`,
    `--server ${shellArgument(serverUrl || usualServer)}`,
    `--token ${shellArgument(secret)}`,
    ...(replace ? ["--replace"] : []),
  ].join(" \\\n  ");
}

/** A running one would write its old keys over the new ones, so enrolling refuses to go on then. */
export const stopCommand = `${compose} --profile worker stop`;

export const startCommand = `${compose} --profile worker up -d`;

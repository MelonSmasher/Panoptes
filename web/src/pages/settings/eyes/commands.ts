// What to type on the host of an eye, in the directory that the bake target eye-host in
// deploy/images makes: it has install.sh, panoptes-hostguard and eye.yaml. install.sh and
// cmd/panoptes-eye say what the commands take.

import { visible } from "../../../text/untrusted";

/** Stands in for the server's address when the server doesn't know it. */
export const usualServer = "https://SERVER:8444";

/** Writes an argument so that a shell takes it as it is, whatever is in it. */
export function shellArgument(value: string): string {
  return /^[\w@%+=:,./-]+$/.test(value) ? value : `'${value.replaceAll("'", `'\\''`)}'`;
}

/** Gets the directory with everything that a host of an eye or a worker needs, and goes there. Doing it again only gets newer files. */
export const getFiles = [
  "docker rm -f eye-host 2>/dev/null",
  "docker create --pull always --name eye-host ghcr.io/melonsmasher/panoptes-eye-host:dev - &&",
  "  docker cp eye-host:/eye-host ~/ && docker rm eye-host && cd ~/eye-host",
].join("\n");

export function guardCommand(interfaces: string[]): string {
  const vlans = interfaces.map((name) => `--vlan ${shellArgument(name)}`);
  return ["sudo ./install.sh", ...(vlans.length > 0 ? vlans : ["--no-vlans"])].join(" ");
}

interface Enrolling {
  serverUrl: string;
  secret: string;
  /** What to call a new eye. One that gets new keys has a name, and gives up the old keys. */
  name?: string;
}

export function enrollCommand({ serverUrl, secret, name }: Enrolling): string {
  // The token doesn't go into the command itself, where everybody on the host could see it for as long as it runs.
  return [
    `echo ${shellArgument(secret)} | docker compose -f eye.yaml run --rm -T eye enroll`,
    `--server ${shellArgument(serverUrl || usualServer)} --token -`,
    name ? `--name ${shellArgument(name)}` : "--replace",
  ].join(" \\\n  ");
}

export const startCommand = "docker compose -f eye.yaml --profile eye up -d";

/** Whether the guard takes it for an interface's name. */
export const isInterface = (name: string) => /^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/.test(name) && !["lo", "all", "default"].includes(name);

/** What the guard is to let in, and on which host. */
export interface Allowing {
  /** An interface that the eye collects on. */
  interface?: string;
  /** Networks that the worker gets into. */
  networks?: string[];
  /** It gets into nothing else then. */
  only?: boolean;
  /** Where a worker always has to get to. The first network that a guard lets one into takes that too. */
  addresses?: { agent: string; nats: string[] };
  /** The guard there has the command. An older one is brought up to date first. */
  canAllow: boolean;
}

/** Has the guard let an eye or a worker in. It finds out by itself how, checks it, and puts it in place. */
export function allowCommand({ interface: name, networks = [], only, addresses, canAllow }: Allowing): string {
  const parts = [
    ...(only ? ["--only"] : []),
    ...(name ? [`--interface ${shellArgument(name)}`] : []),
    ...networks.map((network) => `--network ${shellArgument(network)}`),
    ...(addresses ? [`--agent ${shellArgument(visible(addresses.agent))}`, ...addresses.nats.map((address) => `--nats ${shellArgument(visible(address))}`)] : []),
  ];
  const allow = `sudo panoptes-hostguard allow ${parts.join(parts.length > 2 ? " \\\n  " : " ")}`;
  return canAllow ? allow : `${getFiles} &&\n  sudo ./install.sh && ${allow}`;
}

/** One that's running doesn't let anybody change its keys. */
export const stopCommand = "docker compose -f eye.yaml --profile eye stop";

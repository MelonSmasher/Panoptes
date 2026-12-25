// What to type on the host of an eye, in the directory that the bake target eye-host in
// deploy/images makes: it has install.sh, panoptes-hostguard and eye.yaml. install.sh and
// cmd/panoptes-eye say what the commands take.

/** Stands in for the server's address when the server doesn't know it. */
export const usualServer = "https://SERVER:8444";

/** Writes an argument so that a shell takes it as it is, whatever is in it. */
export function shellArgument(value: string): string {
  return /^[\w@%+=:,./-]+$/.test(value) ? value : `'${value.replaceAll("'", `'\\''`)}'`;
}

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
  return [
    "docker compose -f eye.yaml run --rm eye enroll",
    `--server ${shellArgument(serverUrl || usualServer)}`,
    `--token ${shellArgument(secret)}`,
    name ? `--name ${shellArgument(name)}` : "--replace",
  ].join(" \\\n  ");
}

export const startCommand = "docker compose -f eye.yaml --profile eye up -d";

/** One that's running doesn't let anybody change its keys. */
export const stopCommand = "docker compose -f eye.yaml --profile eye stop";

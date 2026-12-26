import { Link } from "react-router";
import type { Refusal } from "../api/networkSignIns";
import { Untrusted } from "../text/Untrusted";
import { visible } from "../text/untrusted";
import { DeviceName } from "./DeviceName";

const words: Record<string, string> = {
  "wrong password": "Wrong password",
  "password expired": "Password expired",
  "account locked": "Account locked",
  "account disabled": "Account disabled or expired",
  "no such account": "No such account",
  "account not permitted": "Not permitted by the account's settings",
  "no policy fits": "No policy of the sign-in server fits",
  "not allowed": "Not allowed by the sign-in server's rules",
  "certificate not accepted": "Certificate not accepted",
  "method not accepted": "Way of signing in not accepted",
  "server couldn't check": "The sign-in server couldn't check",
  other: "Another reason",
};

/** What a reason is called where one is chosen. */
export const reasonName = (reason: string): string => words[reason] ?? visible(reason);

/** Why somebody was refused. The server doesn't tell a wrong password from a name that there isn't, and only a known one makes it sure. */
export function why({ kind, reason, code }: Pick<Refusal, "kind" | "reason" | "code">): string {
  if (reason === "wrong password" && kind === "unknown") return "Wrong name or password";
  if (reason === "other") return code ? `Another reason, number ${code} on the sign-in server` : "The sign-in server gave no reason";
  return reasonName(reason);
}

/** The access point or the switch, and the Wi-Fi or the port there. */
export function Where({ of: { at, wifi, port, portNumber } }: { of: Refusal }) {
  if (!port) return <>at other places</>;
  return (
    <>
      at <Untrusted text={at || "an unnamed access point"} />
      {wifi && <>, Wi-Fi <Untrusted text={wifi} /></>}
      {portNumber > 0 && `, port ${portNumber}`}
    </>
  );
}

/** The device, or what's known of one that was never let in. */
export function On({ of: { device, mac, vendor } }: { of: Refusal }) {
  if (device) {
    return (
      <Link to={`/device/${encodeURIComponent(device.id)}`}>
        <DeviceName text={device.name || "a device without a name"} />
      </Link>
    );
  }
  return (
    <>
      <span className="mono">{mac}</span>
      {vendor && <>, <Untrusted text={vendor} /></>}
    </>
  );
}

export const often = (times: number): string => (times === 1 ? "Once" : times === 2 ? "Twice" : `${times.toLocaleString("en")} times`);

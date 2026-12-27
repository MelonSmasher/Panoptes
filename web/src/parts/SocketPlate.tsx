import { socketOf } from "./Face";
import "./socketplate.css";

interface Props {
  /** The switch's own name for the port. Its last number is what's printed next to the socket. */
  name: string;
  state?: "up" | "down" | "switched_off" | "unknown";
  /** What's in it is new or wrong. The words next to it say which. */
  bad?: boolean;
  /** It was like that when its switch last said so. */
  old?: boolean;
}

/** A port as on the front of its switch: solid if it's up, and hollow if not. Its name stands next to it. */
export function SocketPlate({ name, state = "unknown", bad, old }: Props) {
  return (
    <span className={["socketplate", `socketplate--${state}`, old && "socketplate--old", bad && "socketplate--bad"].filter(Boolean).join(" ")} aria-hidden="true">
      {socketOf(name)}
    </span>
  );
}

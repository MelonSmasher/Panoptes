import { Link } from "react-router";
import { Untrusted } from "../text/Untrusted";
import { called } from "./words";

/** The device that a server is which sends its lists here. */
export interface Machine {
  id: string;
  name: string;
  /** Only the address that the lists come from says so. */
  probably: boolean;
}

/** Leads to it. Nothing if nobody knows. */
export function RunsOn({ machine }: { machine?: Machine }) {
  if (!machine) return null;
  return (
    <p>
      {machine.probably ? "Probably runs on " : "Runs on "}
      <Link to={`/device/${encodeURIComponent(machine.id)}`}>
        <Untrusted text={called(machine)} />
      </Link>
    </p>
  );
}

export const machineOf = ({ device, deviceProbably: probably }: { device?: { id: string; name: string }; deviceProbably: boolean }): Machine | undefined => device && { id: device.id, name: device.name, probably };

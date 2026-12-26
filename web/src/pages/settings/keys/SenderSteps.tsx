import type { ReactNode } from "react";
import { useSession } from "../../../auth/SessionGate";
import { CopyText } from "../../../parts/CopyText";
import "../eyes/eyes.css";
import { installCommand, leaseZip, signInZip } from "./signInScripts";

/** What to do on the Windows server. The last step is about the key. */
export function SenderSteps({ Heading, server, children }: { Heading: "h2" | "h3"; server: "NPS" | "DHCP"; children: ReactNode }) {
  const { version } = useSession().session;
  const zip = server === "NPS" ? signInZip(version?.name) : leaseZip(version?.name);
  return (
    <ol className="addeye__steps">
      <li>
        <Heading>Download the scripts on the {server} server</Heading>
        <div>
          <a className="button" href={`/api/v1/setup/${zip}`} download={zip}>Download</a>
        </div>
      </li>
      <li>
        <Heading>Run this there as an administrator, in the folder with the download</Heading>
        <CopyText label="The command that installs the scripts" text={installCommand(zip, server)} />
      </li>
      {children}
    </ol>
  );
}

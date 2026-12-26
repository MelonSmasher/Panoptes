import type { ReactNode } from "react";
import { list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { elsewhere, elsewhereMany } from "../../search/parts/affected";
import type { EventDetail, Vulnerability } from "../data/types";

const percent = new Intl.NumberFormat("en", { style: "percent", maximumFractionDigits: 0 });

/** Says which vulnerabilities a device has, and why that's news: "Is likely affected by CVE-… (critical) in nginx 1.24.0". */
export function vulnerabilities(type: string, { worst, total }: Extract<EventDetail, { kind: "vulnerabilities" }>): ReactNode {
  const more = total - worst.length;
  const several = total > 1;
  return (
    <>
      {type === "vuln.named" ? "May be affected by " : worst.some((v) => v.passedOn) ? "Software here or behind this proxy may have " : "Is likely affected by "}
      {(type === "vuln.kev" || type === "vuln.named") && `${several ? elsewhereMany : elsewhere}: `}
      {type === "vuln.epss" && (several ? "vulnerabilities that attackers are expected to use soon: " : "a vulnerability that attackers are expected to use soon: ")}
      {worst.map((one, i) => (
        <span key={one.id}>
          {i > 0 && (more <= 0 && i === worst.length - 1 ? " and " : ", ")}
          <One of={one} likely={type === "vuln.epss"} />
        </span>
      ))}
      {more > 0 && ` and ${more.toLocaleString("en")} more`}
    </>
  );
}

function One({ of: { id, severity, epss, software, passedOn }, likely }: { of: Vulnerability; likely: boolean }) {
  const how = likely && epss !== undefined ? `${percent.format(epss)} within 30 days` : severity;
  return (
    <>
      <Untrusted text={id} />
      {how && (
        <>
          {" "}
          (<Untrusted text={how} />)
        </>
      )}
      {software.length > 0 && (
        <>
          {" "}
          in <Untrusted text={list(software)} />
        </>
      )}
      {passedOn && " (passed on by this proxy)"}
    </>
  );
}

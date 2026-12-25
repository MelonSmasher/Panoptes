import type { ReactNode } from "react";
import { Untrusted } from "../../../text/Untrusted";
import type { Service } from "../data/types";
import { Pivot } from "../parts/Pivot";

const tlsNames: Record<string, string> = { sslv2: "SSL 2", sslv3: "SSL 3", tlsv1: "TLS 1.0", "tlsv1.1": "TLS 1.1", "tlsv1.2": "TLS 1.2", "tlsv1.3": "TLS 1.3" };
const oldTls = new Set(["sslv2", "sslv3", "tlsv1", "tlsv1.1"]);

const valuesOf = ({ fields }: Service, filter: string) => fields.filter((f) => f.filter === filter).map((f) => f.value);

/** The old encryption and file sharing that a service still takes. That it's possible is no fault yet, so nothing is red. */
export function Outdated({ service }: { service: Service }) {
  const tls = valuesOf(service, "ssl.version");
  const old = tls.filter((v) => oldTls.has(v));
  const ssh = valuesOf(service, "ssh.weak");
  const smb = valuesOf(service, "smb.version");
  const [signing] = valuesOf(service, "smb.signing");
  return (
    <>
      {old.length > 0 && (
        <p className="service__outdated">
          {/* The newest that both sides know is agreed on, so that one is the newest it has. */}
          It {old.length === tls.length ? "only takes" : "still takes"} <Listed filter="ssl.version" values={old} names={tlsNames} />, which {old.length === 1 ? "is" : "are"} outdated.
        </p>
      )}
      {ssh.length > 0 && (
        <p className="service__outdated">
          It still offers outdated algorithms: <Listed filter="ssh.weak" values={ssh} />.
        </p>
      )}
      {smb.includes("1") && (
        <p className="service__outdated">
          It {smb.length === 1 ? "only takes" : "still takes"} <Pivot filter="smb.version" value="1" label="SMB 1" />, which is outdated.
        </p>
      )}
      {(signing === "optional" || signing === "off") && (
        <p>
          It <Pivot filter="smb.signing" value={signing} label={signing === "off" ? "can't sign messages" : "doesn't insist on signed messages"} />, so somebody in between could change them.
        </p>
      )}
    </>
  );
}

/** Says so where only one version of TLS was tried. Nobody should take that for good news. */
export function Untried({ service }: { service: Service }) {
  const [agreed] = valuesOf(service, "ssl.version");
  if (!service.otherTlsUntried || !agreed || oldTls.has(agreed)) return null;
  return (
    <p className="service__seen">
      It agreed on <Untrusted text={tlsNames[agreed] ?? agreed} />. Whether it takes older versions too wasn't tried.
    </p>
  );
}

function Listed({ filter, values, names = {} }: { filter: string; values: string[]; names?: Record<string, string> }): ReactNode {
  return values.map((value, i) => (
    <span key={value}>
      {i > 0 && (i === values.length - 1 ? " and " : ", ")}
      <Pivot filter={filter} value={value} label={names[value]} />
    </span>
  ));
}

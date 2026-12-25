import { Untrusted } from "../../../text/Untrusted";
import type { Certificate, Page } from "../data/types";
import { expiry, isExpiring } from "./expiry";
import { Pivot } from "./Pivot";

/** What a web server shows, in a line: the page's title, or where it leads. */
export function PageLine({ page }: { page: Page }) {
  const { status, title, location } = page;
  if (!title && !location) return null;
  return (
    <p className="page-line">
      {title && (
        <span className="page-line__title">
          <Pivot filter="http.title" value={title} />
        </span>
      )}
      {location && (
        <span>
          {title ? "leads to " : "Leads to "}
          <Untrusted text={location} />
        </span>
      )}
      {status >= 400 && (
        <span className="page-line__status">
          answers <Pivot filter="http.status" value={String(status)} />
        </span>
      )}
    </p>
  );
}

/** Until when a certificate is good, if that's worth a word. */
export function Expiry({ certificate }: { certificate: Certificate }) {
  const words = expiry(certificate);
  if (!words) return null;
  return <span className={isExpiring(certificate) ? "certificate-line__alarm" : undefined}>{words}</span>;
}

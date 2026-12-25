import { useState } from "react";
import { Untrusted } from "../../../text/Untrusted";

const longBanner = 8_000;

/** A whole banner. A very long one starts out cut short, to keep the page fast. */
export function Banner({ data }: { data: string }) {
  const [all, setAll] = useState(false);
  if (!data) return null;
  const cut = data.length > longBanner && !all;
  return (
    <>
      <pre className="banner">
        <Untrusted text={cut ? data.slice(0, longBanner) : data} multiline />
      </pre>
      {cut && (
        <button className="button button--quiet" type="button" onClick={() => setAll(true)}>
          Show all {data.length.toLocaleString("en")} characters
        </button>
      )}
    </>
  );
}

import { useState } from "react";
import { Link } from "react-router";
import { Dialog } from "../../../parts/Dialog";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import type { Screenshot } from "../data/types";
import { Ago, At } from "./Ago";
import "./screenshot.css";

/** What a service's picture is of, going by its protocol. */
export const pictured = (protocol: string) => (protocol === "vnc" ? "screen" : protocol === "rtsp" ? "camera's view" : "web page");

interface Props {
  screenshot: Screenshot;
  port: number;
  /** What the device is called. */
  device: string;
  /** What it's a picture of. */
  of?: "web page" | "screen" | "camera's view";
  /** Where to read more about the service. Not set if that's right here. */
  path?: string;
}

/**
 * A web page or a screen as it looked, too small to read. It can be a camera's view or somebody's documents, so
 * it's only large for whoever asks. The page's maker chose what's in it: it's a picture and some
 * words, and never more than that.
 */
export function Thumbnail({ screenshot: { url, taken, text }, port, device, path, of = "web page" }: Props) {
  const [open, setOpen] = useState(false);
  // Which picture couldn't be loaded: the next scan brings another one, with another address.
  const [gone, setGone] = useState<string>();
  if (gone === url) return <p className="shot shot--gone">The screenshot isn't there any more. The next scan takes another.</p>;
  const what = `port ${port} of ${visible(device)}`;
  return (
    <div className="shot">
      <button type="button" aria-label={`Enlarge the screenshot of ${what}`} onClick={() => setOpen(true)}>
        <img src={url} alt="" width={1280} height={800} loading="lazy" decoding="async" onError={() => setGone(url)} />
      </button>
      <p className="shot__when">
        <Ago date={taken} />
      </p>
      {open && (
        <Dialog
          title={
            <>
              Port {port} of <Untrusted text={device} />
            </>
          }
          onClose={() => setOpen(false)}
        >
          <img className="shot__large" src={url} alt={`The ${of} on ${what}`} width={1280} height={800} />
          <p className="shot__about">
            How the {of} looked on <At date={taken} />. {path && <Link to={path}>See the device's services</Link>}
          </p>
          {text && <Words text={text} />}
        </Dialog>
      )}
    </div>
  );
}

/** Only the last change has a picture. It may expire while the timeline is open. */
export function Before({ url, port }: { url: string; port: number }) {
  const [open, setOpen] = useState(false);
  const [gone, setGone] = useState<string>();
  if (gone === url) return null;
  const what = `The page on port ${port} before it changed`;
  return (
    <div className="shot shot--before">
      <button type="button" aria-label={`Enlarge the previous screenshot of port ${port}`} onClick={() => setOpen(true)}>
        <img src={url} alt="" width={1280} height={800} loading="lazy" decoding="async" onError={() => setGone(url)} />
      </button>
      <span className="shot__when">Before</span>
      {open && (
        <Dialog title={what} onClose={() => setOpen(false)}>
          <img className="shot__large" src={url} alt={what} width={1280} height={800} />
        </Dialog>
      )}
    </div>
  );
}

/** Everything that a machine read in a screenshot. */
export function Words({ text }: { text: string }) {
  return (
    <details className="shot__words">
      <summary>The words in it</summary>
      <Untrusted text={text} multiline />
    </details>
  );
}

/** The first few words in a screenshot, on one line. */
export function WordsLine({ text }: { text: string }) {
  if (!text) return null;
  return (
    <p className="shot__line">
      Reads <Untrusted text={text.replace(/\s+/g, " ")} />
    </p>
  );
}

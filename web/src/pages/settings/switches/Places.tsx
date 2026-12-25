import { Link } from "react-router";
import { Untrusted } from "../../../text/Untrusted";

/** Where the server's advice sends somebody on another page. */
const places: Record<string, string> = { "Settings, Eyes": "/settings/eyes", "Settings, Ranges": "/settings/ranges", "Settings, Exclusions": "/settings/exclusions" };
const named = new RegExp(`(${Object.keys(places).join("|")})`);

/** Words of the server, with a link wherever they name another page of the settings. */
export const Places = ({ text }: { text: string }) =>
  text.split(named).map((part, i) => (Object.hasOwn(places, part) ? <Link key={i} to={places[part]!}>{part}</Link> : part && <Untrusted key={i} text={part} />));

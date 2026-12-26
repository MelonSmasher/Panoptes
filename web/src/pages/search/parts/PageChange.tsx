import { Untrusted } from "../../../text/Untrusted";
import { Pivot } from "./Pivot";

type Page = { title: string; app: string; login: boolean };
export type PageChange = { kind: "page_changed"; ip: string; port: number; passedOn?: boolean; from: Page; to: Page };

export function pageChange(value: { ip: string; port: number; passedOn?: boolean; old?: Page; new?: Page }): PageChange {
  const page = ({ title = "", app = "", login = false }: Partial<Page> = {}) => ({ title, app, login });
  return { kind: "page_changed", ip: value.ip, port: value.port, ...(value.passedOn && { passedOn: true }), from: page(value.old), to: page(value.new) };
}

export function PageChanged({ ip, port, from, to, passedOn }: PageChange) {
  const title = (text: string) => text ? <>“<Untrusted text={text} />”</> : "no title";
  const app = from.app && to.app && from.app !== to.app;
  const login = from.login !== to.login;
  const renamed = normalized(from.title) !== normalized(to.title);
  return (
    <>
      The page at <Pivot filter="ip" value={ip} /> on port <Pivot filter="port" value={String(port)} />
      {renamed && <> changed from {title(from.title)} to {title(to.title)}</>}
      {app && <>{renamed ? ". It" : ""} switched from <Untrusted text={from.app} /> to <Untrusted text={to.app} /></>}
      {login && <>{renamed || app ? ". It" : ""} {to.login ? "now asks for a password" : "no longer asks for a password"}</>}
      {!renamed && !app && !login && " changed"}
      {passedOn && ". Passed on by this proxy"}
    </>
  );
}

// Keep in step with withoutNumbers in results.
function normalized(title: string) {
  const value = title.toLowerCase()
    .replace(/^(?:\([0-9]+\)|\[[0-9]+\])\s*|\s*(?:\([0-9]+\)|\[[0-9]+\])$/g, "")
    .replace(/\b[0-9]{1,2}:[0-9]{2}(?::[0-9]{2})?\s*[ap]m\b/g, "0:00 am")
    .replace(/\b(?:(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+[0-9]{1,2}|[0-9]{1,2}\s+(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?))\b/g, "jan 0")
    .replace(/[0-9]+/g, "0");
  return [...value].slice(0, 200).join("");
}

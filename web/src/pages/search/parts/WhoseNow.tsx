import { PersonLink } from "../../../parts/PersonLink";

/** company, personal or unknown, and before that empty if nothing was known. The accounts are empty if nobody is named. */
export interface WhoseChange {
  ownership: string;
  before: string;
  account: string;
  accountBefore: string;
}

/** Another owner or main user, going by the sign-ins. */
export function WhoseNow({ ownership, before, account, accountBefore }: WhoseChange) {
  const who = <PersonLink name={account} />;
  const other = account !== "" && account !== accountBefore;
  const instead = accountBefore && other ? <>, and not <PersonLink name={accountBefore} /></> : null;
  if (ownership !== before && ownership === "unknown" && before) return <>Nobody can tell any more whose it is. Until then, it was {before === "personal" ? "personal" : "the company's"}</>;
  if (ownership !== before && ownership !== "unknown") {
    const has = account && (ownership === "personal" ? <>. It belongs to {who}{instead}</> : <>. {who} mainly uses it{instead}</>);
    return <>It turned out to be {ownership === "personal" ? "personal" : "the company's"}{has}</>;
  }
  return ownership === "personal" ? <>It belongs to {who} now{instead}</> : <>{who} mainly uses it now{instead}</>;
}

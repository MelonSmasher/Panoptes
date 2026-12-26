import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { useSession } from "../../auth/SessionGate";
import { SearchBar } from "../../parts/SearchBar";
import { Part, Section } from "../../parts/Section";
import { Notice } from "../../shell/Notice";
import { useTitle } from "../../shell/useTitle";
import { partQuery, useSettingsApi } from "../settings/data/source";
import { Calls } from "./calls/Calls";
import type { KeyKind } from "./data/types";
import { CreateKey, type Made } from "./keys/CreateKey";
import { Keys } from "./keys/Keys";

/** What people's own programs can ask, and the keys that they need for it. */
export default function ApiPage() {
  const { role } = useSession().session;
  return (
    <>
      <SearchBar />
      {role === "admin" ? <ForAdmins /> : <NotForYou />}
    </>
  );
}

function ForAdmins() {
  // The latest key of each kind that was made here. The server never says it again, and it's gone with the page.
  const [made, setMade] = useState<Partial<Record<KeyKind, Made>>>({});
  const api = useSettingsApi();
  const revoked = [...(useQuery(partQuery(api, "scriptKeys")).data ?? []), ...(useQuery(partQuery(api, "keys")).data ?? [])].filter((key) => key.revoked).map((key) => key.id);
  const secretOf = (kind: KeyKind) => (revoked.includes(made[kind]?.id ?? "") ? undefined : made[kind]?.secret);
  return (
    <Section
      title="API"
      intro="With a key, a program can search, export and look up devices."
      add={{ name: "Create a key", panel: (close) => <CreateKey close={close} onMade={(kind, key) => setMade((before) => ({ ...before, [kind]: key }))} /> }}
    >
      <Calls keys={{ search: secretOf("search"), lookup: secretOf("lookup") }} />
      <Part title="Keys">
        <Keys />
      </Part>
    </Section>
  );
}

function NotForYou() {
  useTitle("API");
  return (
    <Notice heading="h1" title="Only administrators can see this" actions={<Link to="/">Search your devices</Link>}>
      <p>Ask one of them to make a key for you.</p>
    </Notice>
  );
}

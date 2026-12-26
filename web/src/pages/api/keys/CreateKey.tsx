import { useState } from "react";
import { Choice, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import type { Fields } from "../../../parts/useSubmit";
import type { KeyKind } from "../data/types";
import { kindNames } from "./Keys";
import { LookupKeyFields, useNewLookupKey } from "./LookupKeys";
import { Secret } from "./parts";
import { ScriptKeyFields, useNewScriptKey } from "./ScriptKeys";

export interface Made {
  id: string;
  /** What a program sends. */
  secret: string;
}

interface Props {
  close(): void;
  onMade(kind: KeyKind, key: Made): void;
}

/** One place for both kinds of key. What a key may do is chosen here, and never changes. */
export function CreateKey({ close, onMade }: Props) {
  const [kind, setKind] = useState<KeyKind>("search");
  const [created, setCreated] = useState<{ name: string; secret: string }>();
  const [script, lookup] = [useNewScriptKey(), useNewLookupKey()];
  if (created) return <Secret {...created} close={close} />;
  const chosen = kind === "search" ? script : lookup;
  return (
    <Form
      action="Create the key"
      busyAction="Creating it…"
      onCancel={close}
      disabled={!chosen.ready}
      submit={async (field: Fields) => {
        const name = field("name").trim();
        const { key, secret } = await chosen.create(name, field);
        onMade(kind, { id: key.id, secret });
        setCreated({ name, secret });
      }}
    >
      <TextField label="What it's for" name="name" placeholder={kind === "search" ? "Nightly report" : "Perimeter firewall"} maxLength={100} required autoFocus />
      <Choice label="What it may do" name="kind" value={kind} onChange={(value) => setKind(value as KeyKind)} options={(["search", "lookup"] as const).map((value) => ({ value, label: kindNames[value] }))} />
      {kind === "search" ? <ScriptKeyFields {...script} /> : <LookupKeyFields {...lookup} />}
      {window.location.protocol === "http:" && (
        <p>
          <strong>This page doesn't use HTTPS,</strong> so others on the way can read the key.
        </p>
      )}
    </Form>
  );
}

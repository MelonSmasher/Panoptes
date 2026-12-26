import { useState } from "react";
import { Checks, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import type { Action } from "../../../parts/Panels";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { Ago, At, forHowLong } from "../../search/parts/Ago";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { CreatedScriptKey, NewScriptKey, ScriptKey } from "../data/types";
import { Loaded } from "../parts";
import { Revoke, Secret } from "./parts";
import "./keys.css";

const day = 86_400_000;
/** From when on to say that a key is about to fall asleep. */
const soon = 30 * day;

const isOver = ({ revoked, expires }: ScriptKey) => revoked !== undefined || (expires !== undefined && expires <= new Date());

/** What a script can ask. The guide in the repository has the rest. */
const calls: [path: string, what: string][] = [
  ["/api/v1/search?q=port:22", "The devices that a search finds, a page at a time"],
  ["/api/v1/count?q=port:22", "Only how many there are"],
  ["/api/v1/devices/{id}", "One device"],
  ["/api/v1/search/export?q=port:22&end=1", "All of them in one CSV file. With per=service, there's a row for each service"],
];

/** The keys that scripts search and export with. */
export function ScriptKeys() {
  const api = useSettingsApi();
  return (
    <Section
      title="Script keys"
      intro="With a key, a script can search, count and export devices."
      add={{ name: "Create a key", panel: (close) => <CreateKey close={close} /> }}
    >
      <Loaded query={partQuery(api, "scriptKeys")} what="the script keys">
        {(keys) => {
          const [working, over] = [keys.filter((k) => !isOver(k)), keys.filter(isOver)];
          return (
            <>
              {working.length > 0 ? (
                <Entries>
                  {working.map((key) => (
                    <Key key={key.id} of={key} />
                  ))}
                </Entries>
              ) : (
                <Notice title="No script can ask anything" />
              )}
              {over.length > 0 && (
                <details className="more">
                  <summary>Keys that no longer work ({over.length})</summary>
                  <Entries>
                    {over.map((key) => (
                      <Key key={key.id} of={key} />
                    ))}
                  </Entries>
                </details>
              )}
              <details className="more">
                <summary>What a script can ask</summary>
                <dl className="calls">
                  {calls.map(([path, what]) => (
                    <div key={path}>
                      <dt className="mono">{path}</dt>
                      <dd>{what}</dd>
                    </div>
                  ))}
                </dl>
                <p>
                  The key goes in the header <code>Authorization: Bearer</code>, as <code>docs/scripts.md</code> shows.
                </p>
              </details>
            </>
          );
        }}
      </Loaded>
    </Section>
  );
}

function sees({ vulnerabilities, notes }: ScriptKey): string {
  if (vulnerabilities && notes) return "Sees vulnerabilities and notes.";
  if (vulnerabilities) return "Sees vulnerabilities, but no notes.";
  return notes ? "Sees notes, but no vulnerabilities." : "Sees no vulnerabilities and no notes.";
}

function Key({ of: key }: { of: ScriptKey }) {
  const over = isOver(key);
  const asleep = key.sleeps <= new Date();
  const left = key.sleeps.getTime() - Date.now();
  const drowsy = !asleep && left < soon && !(key.expires && key.expires <= key.sleeps);
  const actions: Action[] = [{ name: "Revoke", panel: (close) => <RevokeKey of={key} close={close} /> }];
  if (asleep || drowsy) actions.unshift({ name: asleep ? "Wake it up" : "Keep it awake", panel: (close) => <Wake of={key} asleep={asleep} close={close} /> });
  return (
    <Entry name={key.name} past={over} actions={over ? [] : actions}>
      {!over && asleep && (
        <p>
          <strong>It's asleep,</strong> because nobody has used it for half a year.
        </p>
      )}
      {!over && drowsy && (
        <p>
          <strong>It falls asleep in {forHowLong(new Date(Date.now() - left))}</strong> if nothing uses it until then.
        </p>
      )}
      <p>{sees(key)}</p>
      {key.paused && !key.revoked && <p className="entry__alarm">It pauses until whoever made it is an administrator again.</p>}
      <p className="entry__aside">
        Created <Ago date={key.created} />,{" "}
        {key.lastUsed ? (
          <>
            last used <Ago date={key.lastUsed} />
            {key.lastFrom && (
              <>
                {" "}
                from <Untrusted text={key.lastFrom} />
              </>
            )}
          </>
        ) : (
          "never used"
        )}
        {key.revoked ? (
          <>
            , revoked <Ago date={key.revoked} />
          </>
        ) : (
          key.expires && (
            <>
              , {over ? "worked until" : "works until"} <At date={key.expires} />
            </>
          )
        )}
      </p>
    </Entry>
  );
}

const extras = [
  { value: "vulnerabilities", label: "Known vulnerabilities", hint: "Without this, a search for them is refused." },
  { value: "notes", label: "Notes about devices", hint: "Without this, a search for them is refused." },
];

/** The end of a day that somebody has picked, where they are. */
export function endOf(day: string): Date | undefined {
  const [year, month, date] = day.split("-").map(Number);
  return year && month && date ? new Date(year, month - 1, date + 1, 0, 0, -1) : undefined;
}

const today = () => {
  const now = new Date();
  return [now.getFullYear(), now.getMonth() + 1, now.getDate()].map((n) => String(n).padStart(2, "0")).join("-");
};

function CreateKey({ close }: { close: () => void }) {
  const create = useChange((api, key: NewScriptKey) => api.createScriptKey(key));
  const [created, setCreated] = useState<CreatedScriptKey>();
  const [seen, setSeen] = useState<string[]>([]);
  if (created) {
    const { key, secret } = created;
    return <Secret name={key.name} secret={secret} example={`curl -H "Authorization: Bearer ${secret}" "${window.location.origin}/api/v1/count?q=port:22"`} close={close} />;
  }
  return (
    <Form
      action="Create the key"
      busyAction="Creating it…"
      onCancel={close}
      submit={async (field) => {
        setCreated(
          await create({ name: field("name").trim(), vulnerabilities: seen.includes("vulnerabilities"), notes: seen.includes("notes"), expires: endOf(field("until")) }),
        );
      }}
    >
      <TextField label="What it's for" name="name" placeholder="Nightly report" maxLength={100} required autoFocus />
      <Checks label="What else it gets to see" name="extras" value={seen} onChange={setSeen} options={extras} hint="It never gets screenshots or the text in them." />
      <TextField
        label="Works until the end of"
        name="until"
        type="date"
        min={today()}
        hint="Leave this empty if it should work until somebody revokes it."
      />
      <p>
        Whoever has it can find every device in every address space.
      </p>
      {window.location.protocol === "http:" && (
        <p>
          <strong>This page doesn't use HTTPS,</strong> so others on the way can read the key.
        </p>
      )}
    </Form>
  );
}

function RevokeKey({ of: key, close }: { of: ScriptKey; close: () => void }) {
  const revoke = useChange((api, id: string) => api.revokeScriptKey(id));
  return <Revoke name={key.name} revoke={() => revoke(key.id)} close={close} what="Scripts that use it get no more answers." />;
}

function Wake({ of: key, asleep, close }: { of: ScriptKey; asleep: boolean; close: () => void }) {
  const wake = useChange((api, id: string) => api.wakeScriptKey(id));
  const done = useDone();
  return (
    <Form
      action={asleep ? "Wake the key" : "Keep the key awake"}
      busyAction="Just a moment…"
      onCancel={close}
      submit={async () => {
        await wake(key.id);
        done(asleep ? `The key for ${key.name} works again.` : `The key for ${key.name} stays awake for another half a year.`);
        close();
      }}
    >
      <p>
        {asleep
          ? "Whoever has it can use it again."
          : "It then stays awake for another half a year."}
      </p>
    </Form>
  );
}

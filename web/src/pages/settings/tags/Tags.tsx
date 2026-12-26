import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useContext, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { dayWords } from "../../../parts/dates";
import { CheckField, CodeField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import type { Action } from "../../../parts/Panels";
import { QueryLink } from "../../../parts/QueryLink";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { explainFailure, WrongField, type Refusal } from "../../../parts/useSubmit";
import { useSettled } from "../../../parts/useSettled";
import { counted } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { isChanged } from "../../../api/errors";
import { partQuery, tagRuleDevicesQuery, tagRulePreviewQuery, useChange, useSettingsApi } from "../data/source";
import { tagRulePage, type Some, type TagRulePreview, type TagRule, type TagRuleSettings } from "../data/tagRules";
import { Loaded } from "../parts";
import { useOpened, type Opened } from "../../../parts/useOpened";
import "./tags.css";

/** Which tags devices get by themselves. Everybody can see that, and administrators change it. */
export function Tags() {
  const admin = useSession().session.role === "admin";
  return (
    <Section
      title="Automatic tags"
      intro="Everything that a search finds gets a tag by itself."
      add={admin ? { name: "Add a tag", panel: (close) => <AddTag close={close} /> } : undefined}
    >
      <Loaded query={{ ...partQuery(useSettingsApi(), "tagRules"), refetchInterval: (query) => (query.state.data?.some((r) => r.underway) ? 3_000 : 60_000) }} what="the automatic tags">
        {(rules) => (
          <Entries
            empty={
              <p>There's none yet. Everything that <code>port:502</code> finds could have the tag industrial, for example.</p>
            }
          >
            {rules.map((rule) => (
              <RuleEntry key={rule.id} rule={rule} admin={admin} />
            ))}
          </Entries>
        )}
      </Loaded>
    </Section>
  );
}

function RuleEntry({ rule, admin }: { rule: TagRule; admin: boolean }) {
  const { settings, devices, exceptions, problem, underway } = rule;
  const actions: Action[] = [
    ...(devices + exceptions > 0 ? [{ name: "Devices", panel: () => <Devices rule={rule} /> }] : []),
    ...(admin
      ? [
          { name: "Edit", panel: (close: () => void) => <EditTag rule={rule} close={close} /> },
          { name: "Delete", panel: (close: () => void) => <DeleteTag rule={rule} close={close} /> },
        ]
      : []),
  ];
  return (
    <Entry name={settings.tag} actions={actions} past={!settings.enabled}>
      <p>
        Everything that{" "}
        <QueryLink className="mono" query={settings.query}>
          <Untrusted text={settings.query} />
        </QueryLink>{" "}
        finds
      </p>
      <p>
        {settings.enabled ? (
          <>
            {counted(devices, "device")} {devices === 1 ? "has" : "have"} it because of this
          </>
        ) : (
          "Turned off"
        )}
        {exceptions > 0 && `, and ${counted(exceptions, "device")} never ${exceptions === 1 ? "gets" : "get"} it`}
        {underway && !problem && <span className="entry__aside">, but that's changing right now</span>}
      </p>
      {problem && (
        <p className="entry__alarm">
          <Untrusted text={`It doesn't work: ${problem}`} />
        </p>
      )}
    </Entry>
  );
}

/** What's wrong with a rule, at the field that it's about. If the server is what's wrong, that's at none. */
function explain(error: unknown): Refusal {
  const refusal = explainFailure(error);
  if (/^(a tag |panoptes gives |the alert rule )/i.test(refusal.message)) return { ...refusal, field: "tag" };
  if (/^(there's a mistake in the search|it takes a search|write name:|the search (?!index))/i.test(refusal.message)) return { ...refusal, field: "query" };
  return refusal;
}

/** Shows what's wrong before anybody has sent the form, in the place where it would be after that. */
function Refused({ refusal, children }: { refusal?: Refusal; children: ReactNode }) {
  const sent = useContext(WrongField);
  return <WrongField value={refusal?.field ? { field: refusal.field, message: refusal.message } : sent}>{children}</WrongField>;
}

/** The fields of a rule, with who would get the tag and who would lose one. */
function TagForm({ rule, first = true, action, busyAction, opened, save, close }: { /** What it was when somebody opened it, or what they've been shown since. */ rule?: TagRule; first?: boolean; opened?: Opened; action: string; busyAction: string; save(settings: TagRuleSettings): Promise<unknown>; close: () => void }) {
  const [settings, setSettings] = useState<TagRuleSettings>(rule?.settings ?? { tag: "", query: "", enabled: true });
  const settled = useSettled(settings, 400);
  const was = rule?.settings;
  // After somebody else has changed it, it's for whoever is here to say how it stays, and there has to be a way on.
  const same = first && was !== undefined && was.tag === settled.tag.trim() && was.query === settled.query.trim() && was.enabled === settled.enabled;
  const ready = settled.tag.trim() !== "" && settled.query.trim() !== "" && !same;
  const { data, error, isPlaceholderData } = useQuery({ ...tagRulePreviewQuery(useSettingsApi(), rule?.id, settled, rule?.revision), enabled: ready, placeholderData: keepPreviousData });
  // Nobody should press the button before they've seen what it does.
  const seen = ready && settled === settings && data !== undefined && !isPlaceholderData && !error;
  const refusal = ready && error ? explain(error) : undefined;
  return (
    <Form action={action} busyAction={busyAction} opened={opened} onCancel={close} disabled={!seen} explain={explain} submit={() => save({ ...settings, tag: settings.tag.trim(), query: settings.query.trim() })}>
      {rule && <CheckField label="Turned on" name="enabled" checked={settings.enabled} onChange={(event) => setSettings({ ...settings, enabled: event.target.checked })} />}
      <Refused refusal={refusal}>
        <TextField label="Tag" name="tag" value={settings.tag} onChange={(event) => setSettings({ ...settings, tag: event.target.value })} maxLength={100} autoFocus={!rule} />
        <CodeField
          label="Search that finds the devices"
          name="query"
          value={settings.query}
          onChange={(event) => setSettings({ ...settings, query: event.target.value })}
          placeholder="port:502"
        />
      </Refused>
      {!ready ? null : refusal ? (
        !refusal.field && (
          <p className="form__error" role="alert">
            <Untrusted text={refusal.message} />
          </p>
        )
      ) : (
        <Preview data={data} stale={!seen} was={was?.tag} tag={settled.tag.trim()} enabled={settled.enabled} />
      )}
    </Form>
  );
}

/** What a device loses. Somebody may have given it the same tag by hand, and that one stays. */
const loses = (n: number, tag: string) => `${n === 1 ? "loses" : "lose"} the automatic tag ${tag} now`;

function Preview({ data, stale, was = "", tag, enabled }: { data?: TagRulePreview; stale: boolean; was?: string; tag: string; enabled: boolean }) {
  if (!data) return <p role="status">Looking for who would have it…</p>;
  const { finds, gain, lose, shutOut } = data;
  return (
    <section className={stale ? "tagpreview tagpreview--stale" : "tagpreview"} aria-label="What changes" aria-busy={stale} role="status">
      {gain.total > 0 && <Few some={gain} what={`${gain.total === 1 ? "gets" : "get"} the tag ${tag}`} />}
      {lose.total > 0 && <Few some={lose} what={loses(lose.total, was)} />}
      {gain.total + lose.total === 0 && <p>{!enabled ? "It's off, so no device gets the tag." : finds > 0 ? `Nothing changes: ${finds === 1 ? "the device" : `all ${finds.toLocaleString("en")} devices`} that it finds ${finds === 1 ? "has" : "have"} the tag already.` : "No device matches now. One that does later gets the tag then."}</p>}
      {shutOut.length > 0 && <p>{shutOut.includes("all") ? "No key" : `Keys that may not see ${shutOut.join(" or ")}`} can{shutOut.includes("all") ? "" : "'t"} search for this tag any more.</p>}
    </section>
  );
}

const shownNames = 10;

/** How many devices, and the first few by name. */
function Few({ some: { total, devices }, what }: { some: Some; what: string }) {
  const shown = devices.slice(0, shownNames);
  return (
    <div>
      <p>
        <strong>
          <Untrusted text={`${counted(total, "device")} ${what}`} />
        </strong>
      </p>
      <ul className="tagpreview__names">
        {shown.map(({ id, name }) => (
          <li key={id}>
            <Link to={`/device/${encodeURIComponent(id)}`} target="_blank" rel="noopener">
              <Untrusted text={name || id} />
            </Link>
          </li>
        ))}
        {total > shown.length && <li className="entry__aside">and {(total - shown.length).toLocaleString("en")} more</li>}
      </ul>
    </div>
  );
}

function AddTag({ close }: { close: () => void }) {
  const create = useChange((api, settings: TagRuleSettings) => api.createTagRule(settings));
  const done = useDone();
  return (
    <TagForm
      action="Add the tag"
      busyAction="Adding it…"
      close={close}
      save={async (settings) => {
        await create(settings);
        done(`Added ${settings.tag}.`);
        close();
      }}
    />
  );
}

function EditTag({ rule, close }: { rule: TagRule; close: () => void }) {
  const update = useChange((api, settings: TagRuleSettings, revision?: string) => api.updateTagRule(rule.id, settings, revision));
  const api = useSettingsApi();
  const done = useDone();
  // The list goes on being brought up to date, so rule can be another one by now.
  const [seen, setSeen] = useState(rule);
  const [first, setFirst] = useState(true);
  const latest = async () => (await api.tagRules()).find(({ id }) => id === rule.id);
  const show = async () => {
    const now = await latest();
    if (now) setSeen(now);
    setFirst(false);
    return now;
  };
  const opened = useOpened(rule, show, ({ settings: { tag, query, enabled } }) => [
    { label: "Tag", value: tag }, { label: "Search", value: query }, { label: "Turned on", value: enabled ? "Yes" : "No" },
  ]);
  return (
    <TagForm
      rule={seen}
      first={first}
      action="Save the tag"
      busyAction="Saving it…"
      close={close}
      opened={opened}
      save={async (settings) => {
        try {
          await update(settings, opened.revision());
          done(`Saved ${settings.tag}.`);
        } catch (err) {
          const now = isChanged(err) ? (await latest())?.settings : undefined;
          if (!now || now.tag !== settings.tag || now.query !== settings.query || now.enabled !== settings.enabled) throw err;
          done("It's already saved like that."); // both have done the same
        }
        close();
      }}
    />
  );
}

function DeleteTag({ rule: { id, settings }, close }: { rule: TagRule; close: () => void }) {
  const remove = useChange((api) => api.deleteTagRule(id));
  const done = useDone();
  const { data, error } = useQuery(tagRulePreviewQuery(useSettingsApi(), id, undefined));
  return (
    <Form
      action="Delete it"
      busyAction="Deleting it…"
      danger
      disabled={!data && !error}
      onCancel={close}
      submit={async () => {
        await remove();
        done(`No device gets the tag ${settings.tag} by this search any more.`);
        close();
      }}
    >
      {error ? (
        <p role="alert">
          <Untrusted text={`Nobody can say right now who would lose the tag. ${explainFailure(error).message}`} />
        </p>
      ) : !data ? (
        <p role="status">Looking for who would lose it…</p>
      ) : data.lose.total > 0 ? (
        <Few some={data.lose} what={loses(data.lose.total, settings.tag)} />
      ) : (
        <p>No device loses the tag.</p>
      )}
    </Form>
  );
}

/** Who has a rule's tag because of it, and who never gets it, each with a way to say otherwise. */
function Devices({ rule }: { rule: TagRule }) {
  return (
    <div className="tagdevices">
      {rule.devices > 0 && <DeviceList rule={rule} exceptions={false} title="They have it" />}
      {rule.exceptions > 0 && <DeviceList rule={rule} exceptions title="They never get it" />}
    </div>
  );
}

function DeviceList({ rule, exceptions, title }: { rule: TagRule; exceptions: boolean; title: string }) {
  const [page, setPage] = useState(1);
  const edits = mayEdit(useSession().session);
  const decline = useChange((api, deviceId: string) => api.declineTag(rule.id, deviceId, !exceptions));
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const last = (total: number) => Math.max(1, Math.ceil(total / tagRulePage));
  // Whoever was the only one on the last page can be gone from there.
  const total = exceptions ? rule.exceptions : rule.devices;
  if (page > last(total)) setPage(last(total));
  async function say(deviceId: string) {
    setBusy(true);
    try {
      await decline(deviceId);
      setError("");
    } catch (err) {
      setError(explainFailure(err).message);
    }
    setBusy(false);
  }
  return (
    <section aria-label={title}>
      <h3>{title}</h3>
      {error && (
        <p role="alert">
          <Untrusted text={error} />
        </p>
      )}
      <Loaded query={tagRuleDevicesQuery(useSettingsApi(), rule.id, exceptions, page)} what="the devices">
        {({ total, devices }) => (
          <>
            <ul>
              {devices.map(({ device, since }) => (
                <li key={device.id}>
                  <Link to={`/device/${encodeURIComponent(device.id)}`}>
                    <Untrusted text={device.name || device.id} />
                  </Link>
                  <span className="entry__aside">since {dayWords(since)}</span>
                  {edits && (
                    <button className="word" type="button" disabled={busy} onClick={() => void say(device.id)}>
                      {exceptions ? "Allow it again" : "Take it off"}
                      <span className="visually-hidden">: {visible(device.name || device.id)}</span>
                    </button>
                  )}
                </li>
              ))}
            </ul>
            {last(total) > 1 && (
              <nav className="tagdevices__pages" aria-label={`Pages: ${title}`}>
                <button className="word" type="button" disabled={page <= 1} onClick={() => setPage(page - 1)}>
                  Previous
                </button>
                <span>
                  Page {page} of {last(total)}
                </span>
                <button className="word" type="button" disabled={page >= last(total)} onClick={() => setPage(page + 1)}>
                  Next
                </button>
              </nav>
            )}
          </>
        )}
      </Loaded>
    </section>
  );
}

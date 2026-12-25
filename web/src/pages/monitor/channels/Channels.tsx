import { useInfiniteQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link, useParams } from "react-router";
import { CheckField, Choice, CodeField, LinesField, madeUpPassword, NewSecretField, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { Mistake, type Fields } from "../../../parts/useSubmit";
import { counted, duration, list } from "../../../parts/words";
import { Eye } from "../../../shell/Eye";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { Loaded } from "../../settings/parts";
import { deliveriesQuery, notificationsQuery, useMonitorApi, useMonitorChange } from "../data/source";
import type { Channel, ChannelKind, ChannelSettings, Chat, Delivery, Email, Matrix, Webhook } from "../data/types";

/** Where alerts can go. */
export function Channels() {
  const adding = useParams()["*"] === "add";
  return (
    <Section
      title="Channels"
      intro="A channel is somewhere that alerts can go: a chat, somebody's mailbox or a program of yours. The alerts page says what goes where."
      add={{ name: "Add a channel", panel: (close) => <AddChannel close={close} /> }}
      adding={adding}
    >
      <Loaded query={notificationsQuery(useMonitorApi())} what="the channels">
        {({ channels }) =>
          channels.length > 0 ? (
            <>
              <Entries>
                {channels.map((channel) => (
                  <ChannelEntry key={channel.id} channel={channel} />
                ))}
              </Entries>
              <Failures />
            </>
          ) : (
            <Notice title="No channels yet">
              <p>Add one, send a test message through it, and then choose which alerts it gets.</p>
            </Notice>
          )
        }
      </Loaded>
    </Section>
  );
}

function ChannelEntry({ channel }: { channel: Channel }) {
  const { settings, lastDelivered, failingSince, lastError, warnings } = channel;
  const test = useMonitorChange((api, id: string) => api.testChannel(id));
  const done = useDone();
  const alarm = settings.enabled && failingSince !== undefined;
  return (
    <Entry
      name={settings.name}
      past={!settings.enabled}
      mark={
        <span className={alarm || (settings.enabled && warnings.length > 0) ? "eyemark eyemark--alarm" : "eyemark"} aria-hidden="true">
          <Eye state={!settings.enabled ? "closed" : alarm || warnings.length > 0 ? "half" : "open"} />
        </span>
      }
      actions={[
        { name: "Send a test", run: async () => done(outcome(settings.target.kind, await test(channel.id))) },
        { name: "Edit", panel: (close) => <EditChannel channel={channel} close={close} /> },
        { name: "Delete", panel: (close) => <DeleteChannel channel={channel} close={close} /> },
      ]}
    >
      <p>
        <Where target={settings.target} />
        {!settings.enabled && ". Turned off"}
      </p>
      {alarm && (
        <p className="entry__alarm">
          Nothing has got through for {duration((Date.now() - failingSince.getTime()) / 1000)}
          {lastError && (
            <>
              : <Untrusted text={lastError} />
            </>
          )}
        </p>
      )}
      {warnings.map((warning) => (
        <p key={warning} className="entry__alarm">
          <Untrusted text={warning} />
        </p>
      ))}
      <p className="entry__aside">
        {lastDelivered ? (
          <>
            Last delivered <Ago date={lastDelivered} />
          </>
        ) : (
          "Nothing delivered yet"
        )}
      </p>
    </Entry>
  );
}

/** Says what came of a test message, or throws what went wrong. */
function outcome(kind: ChannelKind, deliveries: Delivery[]): string {
  const failed = deliveries.find((d) => d.state !== "delivered" && d.attempts > 0);
  if (failed) {
    const where = failed.target ? ` for ${failed.target}` : "";
    throw new Mistake(`The test failed${where}: ${failed.error || `the answer was ${failed.statusCode}`}.`);
  }
  if (deliveries.some((d) => d.state === "waiting")) return "The test is on its way. If it doesn't arrive, look here again in a minute.";
  // Teams only says that a workflow has the message, and not whether that posted it.
  if (kind === "teams") return "The workflow took the test. See if it shows up in Teams.";
  return "The test went through. See if it has arrived.";
}

function Where({ target }: { target: ChannelSettings["target"] }): ReactNode {
  switch (target.kind) {
    case "webhook":
      return (
        <>
          Webhook at <Untrusted text={target.url} />
        </>
      );
    case "email":
      return (
        <>
          E-mail to {target.recipients.length > 3 ? counted(target.recipients.length, "address", "addresses") : <Untrusted text={list(target.recipients)} />},
          through <Untrusted text={target.host} />
        </>
      );
    case "matrix":
      return (
        <>
          Encrypted messages in {target.rooms.length > 1 ? counted(target.rooms.length, "Matrix room") : "a Matrix room"}, for{" "}
          {target.allowedUsers.length > 3 ? counted(target.allowedUsers.length, "person", "people") : <Untrusted text={list(target.allowedUsers)} />}
        </>
      );
    case "slack":
    case "teams":
      return `Messages in a ${chats[target.kind].name} channel`;
  }
}

function AddChannel({ close }: { close: () => void }) {
  const create = useMonitorChange((api, settings: ChannelSettings, secret: string) => api.createChannel(settings, secret));
  const done = useDone();
  const [kind, setKind] = useState<ChannelKind>("webhook");
  return (
    <Form
      action="Add the channel"
      busyAction="Adding it…"
      onCancel={close}
      submit={async (field) => {
        const { settings } = await create({ name: field("name").trim(), enabled: true, target: read[kind](field) }, secretOf(kind, field));
        done(`Added ${settings.name}. Send a test through it, and then choose its alerts.`);
        close();
      }}
    >
      <Choice
        label="Kind"
        name="kind"
        value={kind}
        onChange={(next) => setKind(next as ChannelKind)}
        options={[
          { value: "webhook", label: "Webhook", hint: "Signed requests to a program of yours" },
          { value: "email", label: "E-mail", hint: "Through your own mail server" },
          { value: "matrix", label: "Matrix", hint: "End-to-end encrypted, from a bot account that the server is set up with" },
          { value: "slack", label: "Slack", hint: "To one channel. Slack can read the alerts too" },
          { value: "teams", label: "Microsoft Teams", hint: "To one channel, through a workflow. Microsoft can read the alerts too" },
        ]}
      />
      <TextField label="Name" name="name" placeholder="On call" maxLength={100} required />
      <TargetFields key={kind} kind={kind} />
    </Form>
  );
}

function EditChannel({ channel, close }: { channel: Channel; close: () => void }) {
  const update = useMonitorChange((api, id: string, settings: ChannelSettings, secret?: string) => api.updateChannel(id, settings, secret));
  const done = useDone();
  const { name, enabled, target } = channel.settings;
  return (
    <Form
      action="Save the channel"
      busyAction="Saving it…"
      onCancel={close}
      submit={async (field) => {
        const settings = { name: field("name").trim(), enabled: field("enabled") === "on", target: read[target.kind](field) };
        await update(channel.id, settings, secretOf(target.kind, field) || undefined);
        done(`Saved ${settings.name}.`);
        close();
      }}
    >
      <CheckField label="Turned on" name="enabled" defaultChecked={enabled} hint="Alerts that come up while it's off aren't sent later." />
      <TextField label="Name" name="name" defaultValue={name} maxLength={100} required autoFocus />
      <TargetFields kind={target.kind} target={target} hasSecret={channel.hasSecret} />
    </Form>
  );
}

interface TargetProps {
  kind: ChannelKind;
  target?: ChannelSettings["target"];
  hasSecret?: boolean;
}

function TargetFields({ kind, target, hasSecret = false }: TargetProps) {
  if (kind === "webhook") return <WebhookFields target={target as Webhook | undefined} hasSecret={hasSecret} />;
  if (kind === "email") return <EmailFields target={target as Email | undefined} hasSecret={hasSecret} />;
  if (kind === "slack" || kind === "teams") return <ChatFields kind={kind} hasSecret={hasSecret} />;
  return <MatrixFields target={target as Matrix | undefined} />;
}

/** A secret never comes back out of the server, so there's nothing to show in its field. */
const keeps = "Leave this empty to keep the one it has.";

function WebhookFields({ target, hasSecret }: { target?: Webhook; hasSecret: boolean }) {
  return (
    <>
      <CodeField label="URL" name="url" type="url" placeholder="https://hooks.example.com/panoptes" defaultValue={target?.url} maxLength={2048} required />
      <NewSecretField
        label="Secret to sign with"
        name="secret"
        hint={hasSecret ? keeps : "The program at the other end needs it too, to tell that a request is from Panoptes."}
        minLength={16}
        required={!hasSecret}
        makeUp={madeUpPassword}
      />
      <CheckField
        label="Allow plain HTTP"
        name="plainHttp"
        defaultChecked={target?.plainHttp}
        hint="Anyone on the way can read the alerts then, though not change them."
      />
    </>
  );
}

function EmailFields({ target, hasSecret }: { target?: Email; hasSecret: boolean }) {
  return (
    <>
      <LinesField
        label="To"
        name="recipients"
        placeholder={"oncall@example.com\nsam@example.com"}
        defaultValue={target?.recipients.join("\n")}
        hint="One address on each line. Each gets a message of their own."
        required
      />
      <CodeField label="From" name="from" placeholder="Panoptes <panoptes@example.com>" defaultValue={target?.from} required />
      <div className="form__pair">
        <CodeField label="Mail server" name="host" placeholder="mail.example.com" defaultValue={target?.host} required />
        <TextField label="Port" name="port" type="number" min={1} max={65535} defaultValue={target?.port ?? 465} required />
      </div>
      <SelectField label="Encryption" name="security" defaultValue={target?.security ?? "tls"} hint="Panoptes never sends mail without it.">
        <option value="tls">TLS from the start, mostly on port 465</option>
        <option value="starttls">STARTTLS, mostly on port 587</option>
      </SelectField>
      <div className="form__pair">
        <CodeField label="Username" name="username" defaultValue={target?.username} hint="Empty if the server doesn't ask for one." />
        <NewSecretField label="Password" name="secret" hint={hasSecret ? `${keeps} Another server or username needs it again.` : undefined} />
      </div>
    </>
  );
}

function MatrixFields({ target }: { target?: Matrix }) {
  return (
    <>
      <LinesField
        label="Rooms"
        name="rooms"
        placeholder="!abcdef:example.com"
        defaultValue={target?.rooms.join("\n")}
        hint="The ID of one room on each line. It's in the room's advanced settings. Every room has to be encrypted, and the bot has to be in it."
        required
      />
      <LinesField
        label="Who can read the alerts"
        name="users"
        placeholder="@sam:example.com"
        defaultValue={target?.allowedUsers.join("\n")}
        hint="One user on each line. Nobody else gets the keys, even if they're in the room."
        required
      />
    </>
  );
}

const chats: Record<Chat["kind"], { name: string; how: string }> = {
  slack: {
    name: "Slack",
    how: "Make an app at api.slack.com/apps, turn on Incoming Webhooks, and add one for the channel. It starts with https://hooks.slack.com/services/.",
  },
  teams: {
    name: "Teams",
    how: "In the channel's menu, choose Workflows, then \"Send webhook alerts to a channel\", and copy the URL it gives you. Anyone has to be allowed to trigger it.",
  },
};

/** Whoever has the URL can post to the channel, so it's kept like a password. */
function ChatFields({ kind, hasSecret }: { kind: Chat["kind"]; hasSecret: boolean }) {
  return <NewSecretField label="Webhook URL" name="secret" hint={hasSecret ? keeps : chats[kind].how} maxLength={2048} required={!hasSecret} />;
}

const lines = (text: string): string[] => text.split(/[\s,]+/).filter(Boolean);

/** Spaces around a URL come from copying it. In other secrets, they may be meant. */
const secretOf = (kind: ChannelKind, field: Fields) => (kind in chats ? field("secret").trim() : field("secret"));

const read: Record<ChannelKind, (field: Fields) => ChannelSettings["target"]> = {
  webhook(field) {
    const url = field("url").trim();
    const plainHttp = field("plainHttp") === "on";
    if (/^http:/i.test(url) && !plainHttp) throw new Mistake("The URL has to start with https://, unless you allow plain HTTP.", "url");
    return { kind: "webhook", url, plainHttp };
  },
  email: (field) => ({
    kind: "email",
    host: field("host").trim(),
    port: Number(field("port")),
    security: field("security") === "starttls" ? "starttls" : "tls",
    username: field("username").trim(),
    from: field("from").trim(),
    recipients: lines(field("recipients")),
  }),
  matrix: (field) => ({ kind: "matrix", rooms: lines(field("rooms")), allowedUsers: lines(field("users")) }),
  slack: () => ({ kind: "slack" }),
  teams: () => ({ kind: "teams" }),
};

function DeleteChannel({ channel, close }: { channel: Channel; close: () => void }) {
  const remove = useMonitorChange((api, id: string) => api.deleteChannel(id));
  const done = useDone();
  return (
    <Form
      action="Delete the channel"
      busyAction="Deleting it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(channel.id);
        done(`Deleted ${channel.settings.name}.`);
        close();
      }}
    >
      <p>No alerts go there any more, and those that haven't arrived yet are dropped. Its secret is deleted too.</p>
    </Form>
  );
}

/** Leads to the alerts that never arrived, if there are any. */
function Failures() {
  const { data } = useInfiniteQuery(deliveriesQuery(useMonitorApi(), { state: "failed" }));
  const [page] = data?.pages ?? [];
  if (!page?.deliveries.length) return null;
  const many = page.next ? `More than ${page.deliveries.length} alerts` : counted(page.deliveries.length, "alert");
  return (
    <p>
      <span className="entry__alarm">{many} never arrived.</span> <Link to="/monitor/sent?state=failed">See what they were</Link>
    </p>
  );
}

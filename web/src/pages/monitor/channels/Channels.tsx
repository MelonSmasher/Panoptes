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
import { useOpened, type Says } from "../../../parts/useOpened";

/** Where alerts can go. */
export function Channels() {
  const adding = useParams()["*"] === "add";
  return (
    <Section
      title="Channels"
      intro="Where alerts can go: a chat, a mailbox or a program of yours."
      add={{ name: "Add a channel", panel: (close) => <AddChannel close={close} /> }}
      adding={adding}
    >
      <Loaded query={notificationsQuery(useMonitorApi())} what="the channels">
        {({ channels }) => (
          <>
            <Entries
              empty={
                <Notice title="No channels yet">
                  <p>Without one, alerts only show up under Events.</p>
                </Notice>
              }
            >
              {channels.map((channel) => (
                <ChannelEntry key={channel.id} channel={channel} />
              ))}
            </Entries>
            {channels.length > 0 && <Failures />}
          </>
        )}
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
  if (deliveries.some((d) => d.state === "waiting")) return "The test is on its way.";
  // Teams only says that a workflow has the message, and not whether that posted it.
  if (kind === "teams") return "The workflow took the test. See if it shows up in Teams.";
  return "The test went through.";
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
        done(`Added ${settings.name}. Now choose its alerts.`);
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
          { value: "matrix", label: "Matrix", hint: "End-to-end encrypted, from the server's bot account" },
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
  const update = useMonitorChange((api, id: string, settings: ChannelSettings, secret?: string, revision?: string) => api.updateChannel(id, settings, secret, revision));
  const api = useMonitorApi();
  const done = useDone();
  const opened = useOpened(
    channel,
    async () => (await api.notifications()).channels.find(({ id }) => id === channel.id),
    ({ settings: { name, enabled, target } }) => [{ label: "Turned on", value: enabled ? "Yes" : "No" }, { label: "Name", value: name }, ...saysOf(target)],
  );
  const { name, enabled, target } = opened.first.settings;
  return (
    <Form
      action="Save the channel"
      busyAction="Saving it…"
      onCancel={close}
      opened={opened}
      keepsSecret
      submit={async (field) => {
        const settings = { name: field("name").trim(), enabled: field("enabled") === "on", target: read[target.kind](field) };
        await update(channel.id, settings, secretOf(target.kind, field) || undefined, opened.revision());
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

/** What can be set about where a channel's alerts go, as its fields call it. */
function saysOf(target: ChannelSettings["target"]): Says[] {
  switch (target.kind) {
    case "webhook":
      return [{ label: "URL", value: target.url }, { label: "Plain HTTP is allowed", value: target.plainHttp ? "Yes" : "No" }];
    case "email":
      return [
        { label: "To", value: target.recipients.join("\n") },
        { label: "From", value: target.from },
        { label: "Mail server", value: `${target.host}, port ${target.port}` },
        { label: "Encryption", value: target.security === "tls" ? "TLS from the start" : "STARTTLS" },
        { label: "Username", value: target.username || "None" },
      ];
    case "matrix":
      return [{ label: "Rooms", value: target.rooms.join("\n") }, { label: "Who can read them", value: target.allowedUsers.join("\n") }];
    default:
      return []; // there's only the URL, which is a secret
  }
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
        hint={hasSecret ? keeps : "The program at the other end needs it too."}
        minLength={16}
        required={!hasSecret}
        makeUp={madeUpPassword}
      />
      <CheckField
        label="Allow plain HTTP"
        name="plainHttp"
        defaultChecked={target?.plainHttp}
        hint="Anyone on the way can read the alerts then."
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
        hint="One address on each line."
        required
      />
      <CodeField label="From" name="from" placeholder="Panoptes <panoptes@example.com>" defaultValue={target?.from} required />
      <div className="form__pair">
        <CodeField label="Mail server" name="host" placeholder="mail.example.com" defaultValue={target?.host} required />
        <TextField label="Port" name="port" type="number" min={1} max={65535} defaultValue={target?.port ?? 465} required />
      </div>
      <SelectField label="Encryption" name="security" defaultValue={target?.security ?? "tls"}>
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
        hint="One room ID on each line. The rooms have to be encrypted, with the bot in them."
        required
      />
      <LinesField
        label="Who can read the alerts"
        name="users"
        placeholder="@sam:example.com"
        defaultValue={target?.allowedUsers.join("\n")}
        hint="One user on each line. Nobody else in the room can read them."
        required
      />
    </>
  );
}

const chats: Record<Chat["kind"], { name: string; how: string }> = {
  slack: {
    name: "Slack",
    how: "Make an app at api.slack.com/apps, turn on Incoming Webhooks, and add one for the channel.",
  },
  teams: {
    name: "Teams",
    how: "In the channel's menu, choose Workflows, then \"Send webhook alerts to a channel\", let anyone trigger it, and copy the URL.",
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
      <p>Alerts that haven't arrived yet are dropped.</p>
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

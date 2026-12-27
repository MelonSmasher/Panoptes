import { useQuery } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";
import { Link, Navigate, Route, Routes, useLocation, useParams, useSearchParams } from "react-router";
import { TextField } from "../../../parts/fields";
import { Keep, useForms, useSteady } from "../../../parts/Kept";
import { Form } from "../../../parts/Form";
import { usePanels, type Action } from "../../../parts/Panels";
import { Pivots } from "../../../parts/Pivots";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { Table } from "../../../parts/Table";
import { explainFailure } from "../../../parts/useSubmit";
import { capital, counted, every, list } from "../../../parts/words";
import { Eye, type EyeState } from "../../../shell/Eye";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../../search/data/context";
import { portsQuery, waitingQuery } from "../../search/data/queries";
import { Ago, clockTime } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { WaitingAddresses } from "../../search/parts/WaitingAddresses";
import { partQuery, switchesQuery, useChange, useSettingsApi } from "../data/source";
import type { Switch, SwitchCheck, SwitchState, SwitchSuggestion } from "../data/types";
import { methodName } from "../methods";
import { Loaded } from "../parts";
import { LoginList, SameLogins } from "./Logins";
import { AddNetworks, NetworksForm } from "./AddNetworks";
import { Details } from "./GearStates";
import { Networks, OneNetwork, useInNetworks, useNetworks } from "./Networks";
import { formPath, namesOf, networkPath } from "./networks";
import { DeleteSwitch, OutOfService, OutOfServiceLink, TakeOut } from "./OutOfService";
import { inNetwork } from "./addresses";
import { Front } from "./Front";
import { Places } from "./Places";
import { AskIfSame, SameSwitch } from "./SameSwitch";
import { AddSwitch, EditSwitch } from "./SwitchForm";
import "./switches.css";

/** The switches, routers and access points that say where everything is plugged in, and the pages that lead from there. */
export function Switches() {
  return (
    <Details value={(one) => <SwitchDetails one={one} />}>
    <Routes>
      <Route path="out-of-service" element={<OutOfService />} />
      <Route path="same/:id" element={<SameSwitch />} />
      <Route path="edit/:id" element={<EditOne />} />
      <Route path="find" element={<AddNetworks />} />
      <Route path="find/:id" element={<OneNetwork />} />
      <Route path="*" element={<InService />} />
    </Routes>
    </Details>
  );
}

/** One device by itself, which its page in the inventory leads to: for one of its ports, say. It can be in the list of a network that's folded. */
function EditOne() {
  const { id } = useParams();
  const port = useSearchParams()[0].get("port") ?? undefined;
  return (
    <Section title="Network gear" intro={<p><Link to="/settings/switches">All network gear</Link></p>}>
      <Loaded query={switchesQuery(useSettingsApi())} what="the switch">
        {(all) => {
          // A port links by inventory device ID. A replacement links by its switch settings ID.
          const one = all.find((s) => s.deviceId === id) ?? all.find((s) => s.id === id);
          return one ? (
            <Entries>
              <SwitchEntry one={one} edited port={port} />
            </Entries>
          ) : (
            <Notice title="This device isn't read any more">
              <p>Its page has kept its history.</p>
            </Notice>
          );
        }}
      </Loaded>
    </Section>
  );
}

function InService() {
  // Alerts lead here with their network. It has a page of its own, with nothing else on it, that also says if it's gone.
  const gear = useSearchParams()[0].get("gear");
  return gear ? <Navigate to={networkPath({ id: gear })} replace /> : <AllGear />;
}

/** Of the devices that are read without trouble, more than these are folded away. */
const mostFine = 10;

function AllGear() {
  const adding = useParams()["*"] === "add";
  const all = switchesQuery(useSettingsApi());
  const switches = useQuery(all).data;
  const networks = useNetworks();
  const inNetworks = useInNetworks();
  const added = (useLocation().state as { added?: string[] } | null)?.added;
  // Without any, the page is the form that begins it. Whoever wants to add a single one still can.
  const [draft, setDraft] = useState(false);
  const [forms, onForms] = useForms();
  const empty = !added && forms === 0 && (draft || (networks?.length === 0 && switches?.length === 0));
  const single = { name: "Add a single one", panel: (close: () => void) => <AddSwitch close={close} /> };
  return (
    <Section
      title="Network gear"
      intro="Panoptes reads your switches, routers and access points over SNMP."
      add={empty ? undefined : { name: "Add networks", to: formPath }}
    >
      {added && <Added ids={added} />}
      {empty ? (
        <>
          <p className="nets__begin loud">Enter the login of your switches and the networks they're in.</p>
          <div onChangeCapture={() => setDraft(true)}><NetworksForm /></div>
          <Part title="Only one device" add={single} adding={adding}>
            <OutOfServiceLink />
          </Part>
        </>
      ) : (
        <Keep onForms={onForms} gone={false}>
          <Networks added={added} />
          <Part title="Set up by hand" add={single} adding={adding}>
            <Loaded query={all} what="the switches">
              {(some) => (inNetworks ? <Devices all={some.filter((one) => !inNetworks.has(one.id))} others={inNetworks.size > 0} /> : <p role="status">Loading the switches…</p>)}
            </Loaded>
            <OutOfServiceLink />
          </Part>
        </Keep>
      )}
      <Suggestions />
      <SameLogins />
      <LoginList />
    </Section>
  );
}

/** Says once what has just been saved. Whoever loads the page again hasn't saved it again. */
function Added({ ids }: { ids: string[] }) {
  const done = useDone();
  const networks = useNetworks();
  const names = networks?.filter((n) => ids.includes(n.id)).map((n) => n.settings.cidr);
  const said = names && names.length > 0 ? `Saved ${namesOf(names)}.` : "";
  useEffect(() => {
    if (said) done(said);
  }, [said, done]);
  return null;
}

/** Those that no network has in its list, or each would be on the page twice. What isn't as it should be comes first, and of many that are fine, the rest is folded away. */
function Devices({ all: now, others: inNetworks }: { all: Switch[]; others: boolean }) {
  const [forms, onForms] = useForms();
  const all = useSteady(now, forms);
  const latest = new Map(now.map((one) => [one.id, one]));
  const own = all.filter((one) => !one.found);
  // Their network is left alone, or gone.
  const found = all.filter((one) => one.found);
  const fine = own.filter((one) => one.state === "ok");
  const others = own.filter((one) => one.state !== "ok");
  const open = all.some((one) => one.access?.version === "v2c");
  const entries = (some: Switch[]) => (
    <Entries>
      {some.map((one) => (
        <SwitchEntry key={one.id} one={latest.get(one.id) ?? one} />
      ))}
    </Entries>
  );
  return (
    <Keep onForms={onForms} gone={false}>
      {open && <p>SNMPv2c isn't encrypted, so whoever can listen in can read the community string.</p>}
      {own.length === 0 && <p>Nothing {inNetworks && "else "}is set up by hand.</p>}
      {own.length > 0 && (fine.length <= mostFine ? entries(own) : others.length > 0 && entries(others))}
      {fine.length > mostFine && (
        <Folded title={`${fine.length} are read without trouble`}>{() => entries(fine)}</Folded>
      )}
      {found.length > 0 && <Folded title={`${found.length} found by Panoptes, and not read`}>{() => entries(found)}</Folded>}
    </Keep>
  );
}

/** What's in there is only made once somebody opens it. Each device asks for its ports. */
function Folded({ title, children }: { title: string; children(): ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <details className="more" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>{title}</summary>
      {open && children()}
    </details>
  );
}

const looks: Record<SwitchState, { eye: EyeState; words: string }> = {
  ok: { eye: "open", words: "Read without trouble" },
  warning: { eye: "half", words: "Read, but something is missing" },
  waiting: { eye: "half", words: "Not read yet" },
  error: { eye: "closed", words: "Can't be read" },
  off: { eye: "closed", words: "Nobody reads it" },
  excluded: { eye: "closed", words: "Its login isn't sent, because its address is excluded" },
};

function useActions(one: Switch, port?: string): Action[] {
  const { settings, poller } = one;
  const readNow = useChange((api, id: string) => api.readSwitchNow(id));
  const done = useDone();
  return [
  ...(one.macMismatch
    ? [{ name: one.approvedMacs.length > 0 ? "Approve new MAC address" : "Approve MAC address", panel: (close: () => void) => <ApproveMac one={one} close={close} /> }]
    : []),
  ...(one.maybeReplaced ? [{ name: "It was replaced", panel: (close: () => void) => <Replaced one={one} close={close} /> }] : []),
  ...(poller
    ? [
        { name: "Test", panel: (close: () => void) => <Test one={one} close={close} /> },
        {
          name: "Read now",
          run: async () => {
            const { started } = await readNow(one.id);
            done(started > 0 ? `${poller.name} is reading ${settings.name}.` : `${poller.name} was reading ${settings.name} already.`);
          },
        },
      ]
    : []),
  { name: "Edit", panel: (close) => <EditSwitch one={one} port={port} close={close} /> },
  // One that was read has a history that somebody may want back. It can be deleted among those that are out of service.
  one.deviceId === "" ? { name: "Delete", panel: (close) => <DeleteSwitch one={one} close={close} /> } : { name: "Take out of service", panel: (close) => <TakeOut one={one} close={close} /> },
];
}

/** Its form is open if it's edited, for one of its ports if there's one. */
function SwitchEntry({ one, edited = false, port }: { one: Switch; edited?: boolean; port?: string }) {
  const { settings, state, message } = one;
  const alarm = state === "error" || state === "warning";
  return (
    <Entry
      name={settings.name}
      startWith={edited ? "Edit" : undefined}
      mark={
        <span className={alarm ? "eyemark eyemark--alarm" : "eyemark"} aria-hidden="true">
          <Eye state={looks[state].eye} />
        </span>
      }
      picture={<Front one={one} />}
      title={one.deviceId ? <Link to={`/device/${encodeURIComponent(one.deviceId)}`}><Untrusted text={settings.name} /></Link> : undefined}
      actions={useActions(one, port)}
    >
      <p className={alarm ? "entry__alarm" : undefined}>
        {looks[state].words}
        {message && (
          <>
            : <Places text={message} />
          </>
        )}
      </p>
      <About one={one} />
    </Entry>
  );
}

/** The same for one in the list of its network, which says already how it does, and has it taken out of service with "Leave out". */
function SwitchDetails({ one }: { one: Switch }) {
  const { buttons, panel } = usePanels(useActions(one).filter((action) => action.name !== "Take out of service"), one.settings.name, null, "word");
  return (
    <>
      <Front one={one} />
      <About one={one} />
      <div className="gear__acts">{buttons}</div>
      {panel}
    </>
  );
}

/** Where and how it's read, and what's on it. */
function About({ one }: { one: Switch }) {
  const { settings, poller, warnings } = one;
  return (
    <>
      <Load one={one} />
      <p>
        <Pivot filter="ip" value={settings.address} />
        {settings.port !== 161 && `, port ${settings.port}`}, at <Pivot filter="site" value={one.site.name} />
        {poller && (
          <>
            , read by <Pivot filter="eye" value={poller.name} />
          </>
        )}
        {one.access?.login && (
          <>
            {" "}with the login <Untrusted text={one.access.login.name} name />
          </>
        )}
      </p>
      {!one.access && <p className="entry__alarm">It has no login, so it isn't read.</p>}
      {one.decides && (
        <p>
          Other hardware may be at its address. Panoptes decides at the next reading
          {one.decides > new Date() && <> after <time dateTime={one.decides.toISOString()}>{clockTime(one.decides)}</time></>}.
        </p>
      )}
      {one.access?.version === "v2c" && <p className="quiet">SNMPv2c, not encrypted</p>}
      {/* What that means is said once, above all of them. */}
      {warnings.filter((warning) => !warning.startsWith("SNMPv2c isn't encrypted")).map((warning) => (
        <p key={warning}>
          <Untrusted text={warning} />
        </p>
      ))}
      {one.approvedMacs.length > 0 && <ApprovedMacs one={one} />}
      <AskIfSame one={one} />
      <WaitingForIt one={one} />
      {one.collectors.length > 0 && <Collectors one={one} />}
    </>
  );
}

/** How many devices there are on it, and on how many ports. Its uplinks have those of other switches behind them. */
function Load({ one }: { one: Switch }) {
  const { data } = useQuery({ ...portsQuery(useSearchApi(), one.deviceId), enabled: one.deviceId !== "", retry: false });
  const used = data?.ports.filter((p) => p.role !== "uplink" && p.attachedCount > 0) ?? [];
  if (used.length === 0) return null;
  return (
    <p>
      {counted(used.reduce((all, p) => all + p.attachedCount, 0), "device")} on {counted(used.length, "port")}
    </p>
  );
}

/** Hosts behind it that nobody knows more about until it's read again. */
function WaitingForIt({ one }: { one: Switch }) {
  const { data } = useQuery(waitingQuery(useSearchApi()));
  const waiting = data?.routers.find((r) => r.switchId === one.id);
  return (
    waiting && (
      <WaitingAddresses filter={{ deviceId: waiting.router.id }} count={waiting.count}>
        it
      </WaitingAddresses>
    )
  );
}

function Collectors({ one: { collectors, settings } }: { one: Switch }) {
  return (
    <details className="more switch-readings">
      <summary>Reading details</summary>
      <Table label={`Reading details of ${visible(settings.name)}`} columns={["What", "How often", "Last finished", "How it's going"]}>
        {collectors.map((c) => (
          <tr key={c.method}>
            <th scope="row">{capital(methodName(c.method))}</th>
            <td>{capital(every(c.intervalMinutes))}</td>
            <td data-label={c.lastFinished && !c.running ? "Last finished" : undefined}>{c.running ? "Running now" : c.lastFinished ? <Ago date={c.lastFinished} /> : "Never"}</td>
            <td className={c.state === "error" || c.state === "warning" ? "entry__alarm" : undefined}>
              {c.message ? <Untrusted text={c.message} /> : c.state === "ok" ? "Fine" : c.state === "disabled" ? (c.method === "snmp_lldp" ? "LLDP and EDP are off" : "Off") : "Needs a look"}
            </td>
          </tr>
        ))}
      </Table>
    </details>
  );
}

const checkWords: Record<SwitchCheck["state"], string> = {
  ok: "Works",
  empty: "Works, and there's nothing in it",
  missing: "The device doesn't have it",
  failed: "Doesn't work",
  skipped: "Not tried",
};

const profiles: Record<string, string> = { standard: "one that follows the standards", "cisco-ios": "one of Cisco's", "extreme-exos": "one of Extreme's" };

/** Has the eye look at the device with the settings that are saved, and says what it found. */
function Test({ one, close }: { one: Switch; close: () => void }) {
  const api = useSettingsApi();
  const { data, error, isFetching, refetch } = useQuery({
    queryKey: ["switch-test", one.id],
    queryFn: ({ signal }) => api.testSwitch(one.id, signal),
    staleTime: Infinity,
    gcTime: 0,
    retry: false,
    refetchOnReconnect: false,
  });
  if (isFetching) {
    return (
      <p role="status">
        <Untrusted text={one.poller?.name || "The eye"} /> is asking <Untrusted text={one.settings.name} />. That takes up to half a minute…
      </p>
    );
  }
  if (error) return <ErrorNotice error={error} onRetry={() => void refetch()} />;
  if (!data) return null;
  return (
    <>
      <div role="status">
        {data.problem ? (
          <p className="entry__alarm">
            <Untrusted text={data.problem} />
          </p>
        ) : (
          <p>
            <strong>It can be read.</strong> It calls itself <Untrusted text={data.name || "nothing"} />
            {data.description && (
              <>
                , and says that it's: <Untrusted text={data.description} multiline />
              </>
            )}
            {profiles[data.profile] && `. It's read as ${profiles[data.profile]}`}.
          </p>
        )}
      </div>
      {data.checks.length > 0 && (
        <Table label="What was tried" columns={["What", "Result"]}>
          {data.checks.map((check) => (
            <tr key={`${check.method} ${check.vrf}`}>
              <th scope="row">
                {capital(methodName(check.method))}
                {check.vrf && (
                  <>
                    {" in "}
                    <Untrusted text={check.vrf} />
                  </>
                )}
              </th>
              <td className={check.state === "failed" ? "entry__alarm" : undefined}>
                {checkWords[check.state]}
                {check.message && (
                  <>
                    : <Untrusted text={check.message} />
                  </>
                )}
              </td>
            </tr>
          ))}
        </Table>
      )}
      <div className="form__buttons">
        <button className="button button--quiet" type="button" onClick={() => void refetch()}>
          Test it again
        </button>
        <button className="button button--quiet" type="button" onClick={close}>
          Close
        </button>
      </div>
    </>
  );
}

/** v3 or v2c, whichever it's read with now. Its login can be on the way to the other one. */
const readOver = ({ access }: Switch) => access?.inUse ?? access?.version;

function ApprovedMacs({ one }: { one: Switch }) {
  const remove = useChange((api, mac: string) => api.removeSwitchMac(one.id, mac));
  const [error, setError] = useState("");
  const done = useDone();
  return (
    <p>
      Approved MAC {one.approvedMacs.length === 1 ? "address" : "addresses"}:{" "}
      {one.approvedMacs.map((mac, i) => (
        <span key={mac}>
          {i > 0 && ", "}
          <span className="mono">{mac}</span>
          {(one.approvedMacs.length > 1 || readOver(one) === "v3") && (
            <>
              {" "}
              <button
                className="button button--quiet"
                type="button"
                aria-label={`Remove approved MAC ${mac} from ${visible(one.settings.name)}`}
                onClick={async () => {
                  setError("");
                  try {
                    await remove(mac);
                    done(`Removed ${mac} from ${one.settings.name}.`);
                  } catch (err) {
                    setError(explainFailure(err).message);
                  }
                }}
              >
                Remove
              </button>
            </>
          )}
        </span>
      ))}
      {error && <span role="alert"><Untrusted text={error} /></span>}
    </p>
  );
}

function ApproveMac({ one, close }: { one: Switch; close: () => void }) {
  const approve = useChange((api, mac: string) => api.approveSwitchMac(one.id, mac));
  const done = useDone();
  const dualAnswer = one.message.includes("answering for this address at once");
  const knownNew = !dualAnswer && Boolean(one.currentMac && !one.approvedMacs.includes(one.currentMac));
  const hasApproved = one.approvedMacs.length > 0;
  const v2c = readOver(one) === "v2c";
  // A community string goes to whoever has that MAC address. An SNMPv3 login stays with its device, and this says which one that is.
  const then = (what: ReactNode) => v2c
    ? <>The SNMPv2c community string will be sent to {what}.</>
    : "Until you remove this approval, whatever answers with this MAC address gets the device's login.";
  return (
    <Form
      action={hasApproved ? "Approve new MAC address" : "Approve MAC address"}
      busyAction="Approving…"
      onCancel={close}
      submit={async (field) => {
        const mac = knownNew ? one.currentMac! : field("mac").trim();
        await approve(mac);
        done(`Approved ${mac} for ${one.settings.name}.`);
        close();
      }}
    >
      {dualAnswer ? (
        <>
          <p>
            Two devices are answering for <Pivot filter="ip" value={one.settings.address} /> at once
            {hasApproved && (
              <>
                {" "}(approved: <span className="mono">{one.approvedMacs.join(", ")}</span>)
              </>
            )}
            . Approve the second one only if both belong to one stack or pair.
            {" "}{then("that MAC address")}
          </p>
          <TextField label="MAC address" name="mac" required placeholder="00:00:5e:00:53:02" />
        </>
      ) : knownNew ? (
        <p>
          <span className="mono">{one.currentMac}</span> now holds <Pivot filter="ip" value={one.settings.address} />
          {hasApproved && (
            <>
              {" "}instead of the approved <span className="mono">{one.approvedMacs.join(", ")}</span>
            </>
          )}
          .
          {" "}{then(<span className="mono">{one.currentMac}</span>)}
        </p>
      ) : (
        <>
          <p>
            {hasApproved ? (
              <>
                Approved for <Untrusted text={one.settings.name} />: <span className="mono">{one.approvedMacs.join(", ")}</span>.
              </>
            ) : (
              <>
                No MAC address is approved for <Untrusted text={one.settings.name} /> yet.
              </>
            )}{" "}
            {then("that MAC address")}
          </p>
          <TextField label={hasApproved ? "New MAC address" : "MAC address"} name="mac" required placeholder="00:00:5e:00:53:02" />
        </>
      )}
    </Form>
  );
}

/** Its eye sees another device behind a router, and can't tell whether it's this one. */
function Replaced({ one, close }: { one: Switch; close: () => void }) {
  const replaced = useChange((api, id: string) => api.switchReplaced(id));
  const done = useDone();
  return (
    <Form
      action="It was replaced"
      busyAction="Saving…"
      onCancel={close}
      submit={async () => {
        await replaced(one.id);
        done(`${one.settings.name} is read again.`);
        close();
      }}
    >
      <p>
        Its login goes to whatever answers at <Pivot filter="ip" value={one.settings.address} /> now.
      </p>
    </Form>
  );
}

/** Devices that announce themselves as switches. Nothing is sent to them before somebody adds them. */
function Suggestions() {
  const { data } = useQuery(partQuery(useSettingsApi(), "suggestions"));
  const networks = useNetworks();
  const [forms, onForms] = useForms();
  const [leftOut, onLeftOut] = useForms();
  if (!data || !networks) return null;
  // What's in a network with gear is in the list of that, with its reason. That also goes for one that's left alone.
  const elsewhere = ({ settings, addresses }: SwitchSuggestion) => !networks.some((n) => (!settings.spaceId || settings.spaceId === n.space.id) && [settings.address, ...addresses].some((ip) => inNetwork(ip, n.settings.cidr)));
  const open = data.open.filter(elsewhere);
  if (open.length + data.dismissed.length + forms + leftOut === 0) return null;
  return (
    <Part title="Found on your networks" intro="They say they're network gear, in networks where Panoptes doesn't look for it.">
      <Keep onForms={onForms} gone={false}>
        <Entries>
          {open.map((one) => (
            <SuggestionEntry key={one.id} one={one} />
          ))}
        </Entries>
      </Keep>
      {(data.dismissed.length > 0 || leftOut > 0) && (
        <details className="more">
          <summary>Left out ({data.dismissed.length})</summary>
          <Keep onForms={onLeftOut} gone={false}>
            <Entries>
              {data.dismissed.map((one) => (
                <SuggestionEntry key={one.id} one={one} dismissed />
              ))}
            </Entries>
          </Keep>
        </details>
      )}
    </Part>
  );
}

const kinds: Record<string, string> = { bridge: "a switch", router: "a router", wlan_access_point: "an access point" };

function SuggestionEntry({ one, dismissed = false }: { one: SwitchSuggestion; dismissed?: boolean }) {
  const dismiss = useChange((api, id: string) => api.dismissSuggestion(id));
  const restore = useChange((api, id: string) => api.restoreSuggestion(id));
  const done = useDone();
  const says = one.capabilities.flatMap((c) => kinds[c] ?? []);
  const name = one.name || one.addresses[0] || one.mac;
  return (
    <Entry
      name={name}
      past={dismissed}
      actions={[
        { name: "Add", panel: (close) => <AddSwitch suggestion={one} close={close} /> },
        dismissed
          ? { name: "Restore", run: async () => void (await restore(one.id)) }
          : {
              name: "Leave out",
              run: async () => {
                await dismiss(one.id);
                done(`${name} isn't suggested any more.`);
              },
            },
      ]}
    >
      <p>
        Says it's {says.length > 0 ? list(says) : "a network device"}
        {one.description && (
          <>
            : <Untrusted text={one.description} multiline />
          </>
        )}
      </p>
      <p>{one.addresses.length > 0 ? <Pivots filter="ip" of={one.addresses} /> : "It doesn't say at which address it's managed"}</p>
      <p className="entry__aside">
        {one.heard[0] && (
          <>
            Heard by <Untrusted text={one.heard[0].by.name || one.heard[0].by.id} /> on <Untrusted text={one.heard[0].port} />
            {one.heard.length > 1 && ` and in ${counted(one.heard.length - 1, "other place")}`},{" "}
          </>
        )}
        <Ago date={one.lastSeen} />
      </p>
    </Entry>
  );
}

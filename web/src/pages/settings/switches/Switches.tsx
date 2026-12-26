import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link, Navigate, Route, Routes, useParams, useSearchParams } from "react-router";
import { TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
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
import { Ago } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { WaitingAddresses } from "../../search/parts/WaitingAddresses";
import { partQuery, switchesQuery, useChange, useSettingsApi } from "../data/source";
import type { Switch, SwitchCheck, SwitchState, SwitchSuggestion } from "../data/types";
import { methodName } from "../methods";
import { Loaded } from "../parts";
import { LoginList, SameLogins } from "./Logins";
import { LookAfter, LookAfterOffer } from "./LookAfter";
import { Managed, useListedGear } from "./Managed";
import { DeleteSwitch, OutOfService, OutOfServiceLink, TakeOut } from "./OutOfService";
import { FindGear, findPath } from "./FindGear";
import { useReadsGear } from "./GearStates";
import { Front } from "./Front";
import { Places } from "./Places";
import { AskIfSame, SameSwitch } from "./SameSwitch";
import { AddSwitch, EditSwitch } from "./SwitchForm";

/** The switches, routers and access points that say where everything is plugged in, and the pages that lead from there. */
export function Switches() {
  return (
    <Routes>
      <Route path="out-of-service" element={<OutOfService />} />
      <Route path="same/:id" element={<SameSwitch />} />
      <Route path="look-after" element={<LookAfter />} />
      <Route path="find" element={<FindGear />} />
      <Route path="find/:id" element={<FindGear />} />
      <Route path="*" element={<InService />} />
    </Routes>
  );
}

function InService() {
  // Alerts lead here with their network. It has a page of its own, with nothing else on it, that also says if it's gone.
  const gear = useSearchParams()[0].get("gear");
  return gear ? <Navigate to={`/settings/switches/find/${encodeURIComponent(gear)}`} replace /> : <AllGear />;
}

function AllGear() {
  const [what, asked] = (useParams()["*"] ?? "").split("/");
  const adding = what === "add";
  const port = useSearchParams()[0].get("port") ?? undefined;
  const reads = useReadsGear();
  return (
    <Section
      title="Network gear"
      intro="Switches know which device is plugged in where, and routers know who has which address. An eye reads them over SNMP, and never changes anything."
      add={{ name: "Add a network", to: findPath() }}
    >
      <LookAfterOffer />
      <Part title="In use" add={{ name: "Add a single one", panel: (close) => <AddSwitch close={close} /> }} adding={adding}>
        <Loaded query={switchesQuery(useSettingsApi())} what="the switches">
          {(switches) =>
            switches.length > 0 ? (
              <Entries>
                {switches.map((one) => (
                  <SwitchEntry key={one.id} one={one} edited={what === "edit" && one.deviceId === asked} port={port} />
                ))}
              </Entries>
            ) : (
              <Notice title="No switch is read yet">
                <p>Add the network that your switches are in{reads ? "," : ", then each device that's found there,"} and you see which port each device is on. At home, that's mostly the one that everything is in. Routers and access points help too.</p>
              </Notice>
            )
          }
        </Loaded>
        <OutOfServiceLink />
      </Part>
      <Suggestions />
      <Managed />
      <SameLogins />
      <LoginList />
    </Section>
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

/** Its form is open if it's edited, for one of its ports if there's one. */
function SwitchEntry({ one, edited, port }: { one: Switch; edited: boolean; port?: string }) {
  const { settings, state, message, poller, warnings } = one;
  const readNow = useChange((api, id: string) => api.readSwitchNow(id));
  const done = useDone();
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
      actions={[
        ...(one.macMismatch
          ? [{ name: one.approvedMacs.length > 0 ? "Approve new MAC address" : "Approve MAC address", panel: (close: () => void) => <ApproveMac one={one} close={close} /> }]
          : []),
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
        { name: "Edit", panel: (close) => <EditSwitch one={one} port={edited ? port : undefined} close={close} /> },
        // One that was read has a history that somebody may want back. It can be deleted among those that are out of service.
        one.deviceId === "" ? { name: "Delete", panel: (close) => <DeleteSwitch one={one} close={close} /> } : { name: "Take out of service", panel: (close) => <TakeOut one={one} close={close} /> },
      ]}
    >
      <p className={alarm ? "entry__alarm" : undefined}>
        {looks[state].words}
        {message && (
          <>
            : <Places text={message} />
          </>
        )}
      </p>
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
      {warnings.map((warning) => (
        <p key={warning}>
          <Untrusted text={warning} />
        </p>
      ))}
      {one.approvedMacs.length > 0 && <ApprovedMacs one={one} />}
      <AskIfSame one={one} />
      <WaitingForIt one={one} />
      {one.collectors.length > 0 && <Collectors one={one} />}
    </Entry>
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
    <details className="more">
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
                , and says that it's: <Untrusted text={data.description} />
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
    : "Until you remove this approval, Panoptes treats this MAC address as the device's own. It sends the device's login to whatever answers with this MAC address and adds its readings to this device's history.";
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
            . Find out first why they do. Approve a second MAC address only if both belong to this stack or to a pair that shares it on purpose.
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
          . Approve this if it's the device, the hardware was replaced, a stack master changed, or it's a virtual address.
          {" "}{then(<span className="mono">{one.currentMac}</span>)}
        </p>
      ) : (
        <>
          <p>
            {hasApproved ? (
              <>
                Approved for <Untrusted text={one.settings.name} />: <span className="mono">{one.approvedMacs.join(", ")}</span>. Enter the new MAC address if the hardware was
                replaced, a stack master changed, or it's a virtual address.
              </>
            ) : (
              <>
                No MAC address is approved for <Untrusted text={one.settings.name} /> yet. Enter its MAC address{v2c && " so Panoptes only sends the SNMPv2c community string to it"}.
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

/** Devices that announce themselves as switches. Nothing is sent to them before somebody adds them. */
function Suggestions() {
  const { data } = useQuery(partQuery(useSettingsApi(), "suggestions"));
  const listed = useListedGear();
  if (!data) return null;
  const open = data.open.filter(({ settings }) => !listed.has(`${settings.spaceId} ${settings.address}`));
  if (open.length + data.dismissed.length === 0) return null;
  return (
    <Part title="Found on your networks" intro="These say that they're a switch, a router or an access point, and nobody reads them. Panoptes hasn't sent them anything.">
      {open.length > 0 && (
        <Entries>
          {open.map((one) => (
            <SuggestionEntry key={one.id} one={one} />
          ))}
        </Entries>
      )}
      {data.dismissed.length > 0 && (
        <details className="more">
          <summary>Left out ({data.dismissed.length})</summary>
          <Entries>
            {data.dismissed.map((one) => (
              <SuggestionEntry key={one.id} one={one} dismissed />
            ))}
          </Entries>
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
            : <Untrusted text={one.description} />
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

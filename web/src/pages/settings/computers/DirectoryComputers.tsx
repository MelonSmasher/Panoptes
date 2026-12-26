import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import {
  useDirectoryComputers,
  type ComputerSource,
  type ComputerSourceSettings,
  type ComputerStateFilter,
  type ComputerSystemFilter,
  type DirectoryComputer,
  type SignInDirectoryOption,
} from "../../../api/directoryComputers";
import { CheckField, CodeField, LinesField, NewSecretField, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { Table } from "../../../parts/Table";
import { useChoices } from "../../../parts/useChoices";
import type { Fields } from "../../../parts/useSubmit";
import { counted, duration } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import type { TestStep } from "../data/signIn";
import { Steps } from "../sign-in/parts";
import "../../../parts/filterbar.css";
import "../sign-in/sign-in.css";
import "./directoryComputers.css";

const sourcesKey = ["directory-computers", "sources"];
const listKey = ["directory-computers", "list"];
const pageSize = 50;

/** Read-only Active Directory computer sources and the searchable list of computers read from them. */
export function DirectoryComputers() {
  const api = useDirectoryComputers();
  const sources = useQuery({
    queryKey: sourcesKey,
    queryFn: ({ signal }) => api.listSources(signal),
    refetchInterval: ({ state: { data } }) => (data?.sources.some((s) => s.reading) ? 3_000 : 60_000),
  });
  const signInOptions = sources.data?.signInDirectories ?? [];
  const list = sources.data?.sources ?? [];

  return (
    <Section
      title="Directory computers"
      intro="Which operating systems your computers run, read from Active Directory once a day."
      add={{ name: "Add a directory", panel: (close) => <SourceForm signInOptions={signInOptions} close={close} /> }}
    >
      {!sources.data ? (
        sources.error ? <ErrorNotice error={sources.error} onRetry={() => void sources.refetch()} /> : <p role="status">Loading directories…</p>
      ) : list.length === 0 ? (
        <Notice title="No directory yet">
          {signInOptions.length > 0 ? (
            <p>Press "Add a directory" to read with the login from Signing in.</p>
          ) : (
            <p>It takes the name of a domain controller and an ordinary domain account.</p>
          )}
        </Notice>
      ) : (
        <Entries>
          {list.map((source) => (
            <SourceEntry key={source.id} source={source} signInOptions={signInOptions} />
          ))}
        </Entries>
      )}
      {list.length > 0 && <ComputerList sources={list} />}
    </Section>
  );
}

function SourceEntry({ source, signInOptions }: { source: ComputerSource; signInOptions: SignInDirectoryOption[] }) {
  const api = useDirectoryComputers();
  const cache = useQueryClient();
  const done = useDone();
  const invalidate = async () => {
    await cache.invalidateQueries({ queryKey: ["directory-computers"] });
  };
  const { settings } = source;
  const unknown = source.unknownComputers ?? 0;
  const totalStored = source.enabledComputers + source.disabledComputers + unknown;
  const { lastGood, lastGoodCount } = source;
  const failingFor = source.failingSince ? (Date.now() - source.failingSince.getTime()) / 1000 : 0;

  return (
    <Entry
      name={settings.name}
      past={!source.on}
      actions={[
        ...(source.turnedOff && !source.on
          ? [
              {
                name: "Turn on",
                run: async () => {
                  await api.turnOnSource(source.id, source.revision);
                  done(`Reading computers from ${settings.name} is on.`);
                  await invalidate();
                },
              },
            ]
          : []),
        ...(source.on && !source.reading
          ? [
              {
                name: "Read now",
                run: async () => {
                  await api.readNow(source.id);
                  done(`Reading computers from ${settings.name} now.`);
                  await invalidate();
                },
              },
            ]
          : []),
        { name: "Edit", panel: (close) => <SourceForm source={source} signInOptions={signInOptions} close={close} /> },
        ...(source.on
          ? [{ name: "Turn off", panel: (close: () => void) => <TurnOff source={source} close={close} /> }]
          : []),
        { name: "Delete", panel: (close) => <Remove source={source} close={close} /> },
      ]}
    >
      <p>
        {settings.reuseLogin ? (
          <>
            Active Directory using the login from <Untrusted text={source.signInName || "Signing in"} />
            {!source.on && ". Turned off"}
          </>
        ) : (
          <>
            Active Directory at <Untrusted text={settings.servers.join(", ")} />
            {!source.on && ". Turned off"}
          </>
        )}
      </p>
      {source.secretLost ? (
        <p className="entry__alarm">
          Its login password can't be read any more. Press Edit, and enter it again.
        </p>
      ) : source.signInRemoved ? (
        <p className="entry__alarm">The directory from Signing in was removed. Press Edit and enter another login.</p>
      ) : source.lastError && (source.on || !source.turnedOff) ? (
        <p className="entry__alarm">
          {source.lastError}
          {!source.on && " Press Edit and fix it."}
          {source.on && failingFor >= 3600 && ` It's been like this for ${duration(failingFor)}.`}
        </p>
      ) : null}
      {source.lastTruncated && (
        <p className="entry__alarm">
          The last read stopped at the limit of 50,000 computers. Narrow the base to a smaller organizational unit.
        </p>
      )}
      {source.dropHeldAt && (
        <p className="entry__alarm">
          {source.dropHeldReads >= 2 ? "The last two daily reads" : <>The last read, <Ago date={source.dropHeldAt} />,</>} found only{" "}
          {(source.dropHeldTotal - source.dropHeldCount).toLocaleString()} of the {counted(source.dropHeldTotal, "computer")}. If the others are still missing{" "}
          {source.dropHeldReads >= 2 ? "tomorrow" : "in two days"}, they count as gone.
        </p>
      )}
      <p className="entry__aside">
        {source.reading && <span role="status">{lastGood ? "Reading again now. " : "Reading now."}</span>}
        {lastGood ? (
          <>
            {/* What the last read found isn't always all that the list has. If it's much less, that's said above. */}
            {source.dropHeldAt ? (
              <>The list still has {counted(totalStored, "computer")}</>
            ) : (
              <>
                Read {counted(lastGoodCount, "computer")} <Ago date={lastGood} />
                {lastGoodCount !== totalStored && <>. The list has {totalStored.toLocaleString()}</>}
              </>
            )}{" "}
            ({source.enabledComputers.toLocaleString()} enabled, {source.disabledComputers.toLocaleString()} disabled
            {unknown > 0 && `, ${unknown.toLocaleString()} without a state`}
            {source.goneComputers > 0 ? `, ${source.goneComputers.toLocaleString()} gone` : ""}).
          </>
        ) : source.reading ? null : source.on ? (
          "Nothing read yet."
        ) : source.turnedOff ? (
          "Press Turn on to read it once a day."
        ) : (
          "Not working yet."
        )}
      </p>
    </Entry>
  );
}

function SourceForm({
  source,
  signInOptions,
  close,
}: {
  source?: ComputerSource;
  signInOptions: SignInDirectoryOption[];
  close: () => void;
}) {
  const api = useDirectoryComputers();
  const cache = useQueryClient();
  const done = useDone();
  const [saved, setSaved] = useState<ComputerSource | undefined>(source);
  const [steps, setSteps] = useState<TestStep[]>();
  const was = saved?.settings;
  const validSignIn = Boolean(was?.signInDirectoryId && signInOptions.some((o) => o.id === was.signInDirectoryId));
  const initialSignIn = !saved ? (signInOptions.find((o) => o.on) ?? signInOptions[0]) : undefined;
  const [name, setName] = useState(was?.name ?? initialSignIn?.name ?? "");
  const [signInId, setSignInId] = useState(validSignIn ? was!.signInDirectoryId : (initialSignIn?.id ?? ""));
  const [reuseLogin, setReuseLogin] = useState(saved ? validSignIn && Boolean(was?.reuseLogin) : Boolean(initialSignIn));
  // Whoever unticks the shared login keeps its servers, and only enters another login.
  const from = was && !was.reuseLogin ? was : signInOptions.find((o) => o.id === signInId);
  const [serversText, setServersText] = useState((from?.servers ?? []).join("\n"));
  const [startTls, setStartTls] = useState(from?.startTls ?? false);
  const [caText, setCaText] = useState(from?.ca ?? "");
  const [login, setLogin] = useState(was?.serviceAccount ?? "");
  const [refusals, setRefusals] = useState(0);
  // A password is for one login at one place. Whoever changes either enters it again, and so does whoever has just seen it fail. The one
  // that was saved needn't be sent again for another base.
  const connection = JSON.stringify([serverList(serversText), startTls, caText.trim(), login.trim()]);
  const savedConnection = was && !was.reuseLogin ? JSON.stringify([was.servers, was.startTls, was.ca.trim(), was.serviceAccount.trim()]) : undefined;
  const passwordAgain = !saved || saved.secretLost || connection !== savedConnection;

  const pickSignIn = (nextId: string) => {
    const prev = signInOptions.find((o) => o.id === signInId);
    setSignInId(nextId);
    const chosen = signInOptions.find((o) => o.id === nextId);
    if (!chosen) {
      setReuseLogin(false);
      if (!saved && prev && name === prev.name) setName("");
      return;
    }
    if (!saved && (!name || (prev && name === prev.name))) setName(chosen.name);
    setReuseLogin(true);
    setServersText(chosen.servers.join("\n"));
    setStartTls(chosen.startTls);
    setCaText(chosen.ca);
  };

  return (
    <Form
      action={saved ? "Save changes" : "Save directory"}
      busyAction="Checking and saving…"
      onCancel={close}
      submit={async (field) => {
        const settings = readForm(field, signInId, reuseLogin);
        const secret = reuseLogin ? "" : field("password");
        const res = saved
          ? await api.updateSource(saved.id, saved.revision, settings, secret || undefined)
          : await api.createSource(settings, secret);
        await cache.invalidateQueries({ queryKey: ["directory-computers"] });
        if (res.passed) {
          done(saved ? `Saved ${settings.name}.` : `Saved ${settings.name}. Reading computers now.`);
          close();
          return;
        }
        setSaved(res.source);
        setSteps(res.steps);
        if (!settings.reuseLogin) {
          // As it was saved: with another way to write a server, it would look like another one. A shared login has none of its own.
          setServersText(res.source.settings.servers.join("\n"));
          setCaText(res.source.settings.ca);
          setLogin(res.source.settings.serviceAccount);
        }
        setRefusals((n) => n + 1);
      }}
    >
      <TextField
        label="Name"
        name="name"
        placeholder="Office AD"
        value={name}
        onChange={(e) => setName(e.target.value)}
        maxLength={40}
        required
        autoFocus
      />
      {signInOptions.length > 0 && (
        <>
          <SelectField
            label="Server from Signing in"
            name="signInId"
            value={signInId}
            onChange={(e) => pickSignIn(e.target.value)}
          >
            <option value="">Enter servers by hand</option>
            {signInOptions.map((opt) => (
              <option key={opt.id} value={opt.id}>
                {opt.name}
              </option>
            ))}
          </SelectField>
          {signInId && (
            <CheckField
              label="Reuse its login as well"
              name="reuseLogin"
              checked={reuseLogin}
              onChange={(e) => setReuseLogin(e.target.checked)}
            />
          )}
        </>
      )}
      {!reuseLogin && (
        <>
          <LinesField
            label="Servers"
            name="servers"
            placeholder={"dc1.example.com\ndc2.example.com"}
            value={serversText}
            onChange={(e) => setServersText(e.target.value)}
            hint="One on each line, as it's called in its certificate."
            required
          />
          <SelectField
            label="Encryption"
            name="encryption"
            value={startTls ? "starttls" : "tls"}
            onChange={(e) => setStartTls(e.target.value === "starttls")}
          >
            <option value="tls">From the start (LDAPS), on port 636</option>
            <option value="starttls">StartTLS, on port 389</option>
          </SelectField>
          <CodeField
            label="Login"
            name="serviceAccount"
            placeholder="panoptes@example.com"
            value={login}
            onChange={(e) => setLogin(e.target.value)}
            hint="It only needs to read."
            required
          />
          <NewSecretField
            key={`${refusals} ${connection}`} // empty again with each of these
            label="Its password"
            name="password"
            hint={!passwordAgain ? "Empty keeps the one it has." : saved ? "Enter it again for these servers and this login." : undefined}
            required={passwordAgain}
          />
        </>
      )}
      <CodeField
        label="Where computers are"
        name="base"
        placeholder="OU=Workstations,DC=example,DC=com"
        defaultValue={was?.base}
        hint="Empty means the whole domain."
      />
      {!reuseLogin && (
        <details className="more" open={Boolean(caText)}>
          <summary>Certificate authority</summary>
          <div className="dircomp__details">
            <LinesField
              label="Certificate of the authority"
              name="ca"
              className="input input--code dircomp__ca"
              placeholder="-----BEGIN CERTIFICATE-----"
              value={caText}
              onChange={(e) => setCaText(e.target.value)}
            />
          </div>
        </details>
      )}
      <div role="status">{steps && <Steps steps={steps} />}</div>
    </Form>
  );
}

function serverList(text: string): string[] {
  return text.split(/[\s,]+/).filter(Boolean);
}

function readForm(field: Fields, signInDirectoryId: string, reuseLogin: boolean): ComputerSourceSettings {
  return {
    name: field("name").trim(),
    signInDirectoryId: reuseLogin ? signInDirectoryId : "",
    reuseLogin,
    servers: reuseLogin ? [] : serverList(field("servers")),
    startTls: !reuseLogin && field("encryption") === "starttls",
    ca: reuseLogin ? "" : field("ca").trim(),
    serviceAccount: reuseLogin ? "" : field("serviceAccount").trim(),
    base: field("base").trim(),
  };
}

function TurnOff({ source, close }: { source: ComputerSource; close: () => void }) {
  const api = useDirectoryComputers();
  const cache = useQueryClient();
  const done = useDone();
  return (
    <Form
      action="Turn off"
      busyAction="Turning off…"
      onCancel={close}
      submit={async () => {
        await api.turnOffSource(source.id);
        done(`Turned off ${source.settings.name}.`);
        await cache.invalidateQueries({ queryKey: ["directory-computers"] });
        close();
      }}
    >
      <p>Computers already read from <Untrusted text={source.settings.name} /> stay in the list.</p>
    </Form>
  );
}

function Remove({ source, close }: { source: ComputerSource; close: () => void }) {
  const api = useDirectoryComputers();
  const cache = useQueryClient();
  const done = useDone();
  return (
    <Form
      action="Delete directory"
      busyAction="Deleting…"
      danger
      onCancel={close}
      submit={async () => {
        await api.deleteSource(source.id);
        done(`Deleted ${source.settings.name} and its computer list.`);
        await cache.invalidateQueries({ queryKey: ["directory-computers"] });
        close();
      }}
    >
      <p>
        All computers read from <Untrusted text={source.settings.name} /> are deleted, too.
      </p>
    </Form>
  );
}

/** What can be in the address. Anything else there counts as all of them. */
const states = ["active", "disabled", "gone"] as const;
const systems = ["windows", "other"] as const;

function ComputerList({ sources }: { sources: ComputerSource[] }) {
  const api = useDirectoryComputers();
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  // They're in the page's address, so that a reload keeps them. What's typed stays out of it, because it's mostly somebody's computer.
  const [chosen, choose] = useChoices("state", "system", "directory");
  const state: ComputerStateFilter = states.find((one) => one === chosen.state) ?? "all";
  const system: ComputerSystemFilter = systems.find((one) => one === chosen.system) ?? "all";
  const sourceId = sources.find((s) => s.id === chosen.directory)?.id ?? "";
  const [offset, setOffset] = useState(0);

  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(searchInput), 250);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const query = { sourceId, search, state, system, pageSize, offset };
  // Once a read is over, there's something new, and nobody has to load the page again.
  const lastRead = Math.max(0, ...sources.map((s) => s.lastRead?.getTime() ?? 0));
  const { data, error, refetch, isFetching } = useQuery({
    queryKey: [...listKey, query, lastRead],
    queryFn: ({ signal }) => api.listComputers(query, signal),
    placeholderData: (prev) => prev,
  });

  const resetPage = () => setOffset(0);
  const computers = data?.computers ?? [];
  const total = data?.total ?? 0;

  return (
    <Part
      title="Computers in the directory"
      intro={
        data
          ? `${data.enabledTotal.toLocaleString()} enabled, ${data.disabledTotal.toLocaleString()} disabled, ${data.goneTotal.toLocaleString()} gone.`
          : "Every computer read from Active Directory, including those that are switched off."
      }
    >
      <form className="filterbar" role="search" aria-label="Filter computers in the directory" onSubmit={(e) => e.preventDefault()}>
        <TextField
          label="Search"
          name="search"
          placeholder="Name, Windows 11, LTSC, 26100…"
          value={searchInput}
          onChange={(e) => {
            setSearchInput(e.target.value);
            resetPage();
          }}
        />
        <SelectField
          label="State"
          name="state"
          value={state}
          onChange={(e) => {
            choose("state", e.target.value === "all" ? "" : e.target.value);
            resetPage();
          }}
        >
          <option value="all">All states</option>
          <option value="active">Enabled</option>
          <option value="disabled">Disabled</option>
          <option value="gone">Gone</option>
        </SelectField>
        <SelectField
          label="System"
          name="system"
          value={system}
          onChange={(e) => {
            choose("system", e.target.value === "all" ? "" : e.target.value);
            resetPage();
          }}
        >
          <option value="all">All systems</option>
          <option value="windows">Windows</option>
          <option value="other">Other</option>
        </SelectField>
        {sources.length > 1 && (
          <SelectField
            label="Directory"
            name="source"
            value={sourceId}
            onChange={(e) => {
              choose("directory", e.target.value);
              resetPage();
            }}
          >
            <option value="">All directories</option>
            {sources.map((s) => (
              <option key={s.id} value={s.id}>
                {s.settings.name}
              </option>
            ))}
          </SelectField>
        )}
      </form>

      {error ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : !data ? (
        <p role="status">Loading computers…</p>
      ) : computers.length === 0 ? (
        <Notice title={search || state !== "all" || system !== "all" ? "No computers match" : "No computers read yet"}>
          <p>
            {search || state !== "all" || system !== "all"
              ? "Try another search or show all states."
              : "They show up here after the first read."}
          </p>
        </Notice>
      ) : (
        <>
          {data.dnsKnowsNone && (
            <Notice title="This server's DNS knows none of these computers">
              <p>Have it use the domain's DNS servers, so that the names lead to devices.</p>
            </Notice>
          )}
          <Table
            label="Computers in the directory"
            columns={["Computer", "System and version", "Last sign-in", "State"]}
          >
            {computers.map((c) => (
              <ComputerRow key={`${c.sourceId}:${c.objectId}`} computer={c} showSource={sources.length > 1} />
            ))}
          </Table>
          {total > pageSize && (
            <div className="dircomp__pager" aria-busy={isFetching}>
              <span className="dircomp__meta">
                Showing {(offset + 1).toLocaleString()} to {Math.min(offset + computers.length, total).toLocaleString()} of {total.toLocaleString()}
              </span>
              <div className="dircomp__pager-actions">
                <button className="word" type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - pageSize))}>
                  Previous
                </button>
                <button className="word" type="button" disabled={offset + pageSize >= total} onClick={() => setOffset(offset + pageSize)}>
                  Next
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </Part>
  );
}

function ComputerRow({ computer: c, showSource }: { computer: DirectoryComputer; showSource: boolean }) {
  const muted = c.disabled || Boolean(c.goneAt);
  const title = c.cn || c.accountName || c.dnsHostName || c.objectId;
  const showFqdn = c.dnsHostName && c.dnsHostName.toLowerCase() !== title.toLowerCase();
  const primaryOS = c.release || c.os || "Not reported";
  const showEdition = Boolean(c.os && c.os !== primaryOS);

  return (
    <tr className={muted ? "dircomp__row--muted" : undefined}>
      <th scope="row">
        <div className="dircomp__name">
          <span>
            {c.deviceId ? (
              <Link to={`/device/${encodeURIComponent(c.deviceId)}`}>
                <Untrusted text={title} />
              </Link>
            ) : (
              <Untrusted text={title} />
            )}
          </span>
          {c.probably && <span className="dircomp__meta">Probably this device</span>}
          {c.dnsIp && (
            <span className="dircomp__meta">
              DNS says it's at {c.dnsDeviceId ? <Link className="mono" to={`/device/${encodeURIComponent(c.dnsDeviceId)}`}>{c.dnsIp}</Link> : <span className="mono">{c.dnsIp}</span>}
            </span>
          )}
          {showFqdn && (
            <span className="mono dircomp__fqdn">
              <Untrusted text={c.dnsHostName} />
            </span>
          )}
          {showSource && (
            <span className="dircomp__meta">
              <Untrusted text={c.sourceName} />
            </span>
          )}
        </div>
      </th>
      <td data-label="System and version">
        <div className="dircomp__os">
          <span className="dircomp__release">
            <Untrusted text={primaryOS} />
          </span>
          {(showEdition || c.osVersion) && (
            <span className="dircomp__edition">
              {showEdition && <Untrusted text={c.os} />}
              {showEdition && c.osVersion && ", "}
              {c.osVersion && (
                <span className="mono">
                  <Untrusted text={c.osVersion} />
                </span>
              )}
            </span>
          )}
          {!c.isWindows && c.os && <span className="dircomp__meta">As of joining the domain</span>}
        </div>
      </td>
      <td data-label="Last sign-in">
        {c.lastLogon ? <Ago date={c.lastLogon} /> : <span className="dircomp__meta">Not reported</span>}
      </td>
      <td data-label="State">
        {c.goneAt ? (
          <>
            Gone <Ago date={c.goneAt} />
          </>
        ) : c.stateUnknown ? (
          <span className="dircomp__meta">Not reported</span>
        ) : c.disabled ? (
          "Disabled"
        ) : (
          "Enabled"
        )}
      </td>
    </tr>
  );
}

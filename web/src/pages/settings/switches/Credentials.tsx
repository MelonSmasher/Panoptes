import { useState, type ReactNode } from "react";
import { CopyText } from "../../../parts/CopyText";
import { Choice, CodeField, madeUpPassword, NewSecretField, SecretField, SelectField } from "../../../parts/fields";
import type { Fields } from "../../../parts/useSubmit";
import { visible } from "../../../text/untrusted";
import type { ShownAccess, SnmpCredentials, SwitchSuggestion } from "../data/types";
import { guess, kinds, type KindOfSwitch } from "./kinds";
import "./switches.css";

export const describe = ({ version, user, priv }: ShownAccess) =>
  version === "v3" ? `SNMPv3 as ${visible(user)}, ${priv === "none" ? "not encrypted" : "encrypted"}` : "a community string for SNMPv2c";

/** Describes a login for a conflict notice, including SNMPv3 protocols (never a passphrase or community). */
export const describeInNotice = ({ version, user, auth, priv }: ShownAccess) =>
  version === "v3"
    ? `SNMPv3 as ${visible(user)}, ${auth || "sha256"}, ${priv === "none" ? "not encrypted" : priv || "aes128"}`
    : "a community string for SNMPv2c";

interface Options {
  /** What it's read with until now. */
  saved?: ShownAccess;
  isNew: boolean;
  suggestion?: SwitchSuggestion;
  /** It stays with the version of SNMP that it has, because devices take it. */
  sameVersion?: boolean;
  /** What most of them seem to be. */
  likely?: KindOfSwitch;
  /** It goes to whatever is found in a network. So it's encrypted, and better made up than thought up. */
  forNetwork?: boolean;
}

interface Credentials {
  /** What the switch is, with where to turn SNMP on there. What to ask for depends on it. */
  whatItIs: ReactNode;
  fields: ReactNode;
  /** Whether that has been said. */
  known: boolean;
  version: "v3" | "v2c";
  read(field: Fields): SnmpCredentials;
}

/** Asks for the credentials of one switch, or of a login that several take. */
export function useCredentials({ saved, isNew, suggestion, sameVersion = false, forNetwork = false, likely }: Options): Credentials {
  const [version, setVersion] = useState<"v3" | "v2c">(saved?.version === "v2c" ? "v2c" : "v3");
  // Nobody knows what a new one is before somebody says so, and its credentials depend on it.
  const [kind, setKind] = useState<KindOfSwitch | undefined>(forNetwork ? likely : isNew ? guess(suggestion) : "other");
  // For a whole network, it only says where to turn SNMP on. So nobody has to choose one.
  const shownAs = kind ?? (forNetwork ? "other" : undefined);
  const about = shownAs && kinds[shownAs];
  const [auth, setAuth] = useState(saved?.auth || about?.auth || "");
  const [priv, setPriv] = useState(saved?.priv || about?.priv || "");
  const [user] = useState(saved?.user);
  const [secrets, setSecrets] = useState<Secrets>({ user: "panoptes", auth: "", priv: "" });

  // For a network, it comes after the fields, with what's in them.
  const turnOn = about && (
    <div className="switchform__turnon">
      {about.turnOn.map((line) => (
        <p key={line}>{forNetwork ? line.replace("with two passphrases of your own", "with the user and the passphrases from above") : line}</p>
      ))}
      {about.commands && <CopyText text={forNetwork ? fillIn(about.commands, secrets) : about.commands} label="What to enter on the switch" />}
    </div>
  );
  const pick = (
    <div className="form__pair">
      <SelectField
        label={forNetwork ? "Show the steps for" : "What is it?"}
        name="kind"
        value={shownAs ?? ""}
        onChange={(event) => {
          const next = event.target.value as KindOfSwitch;
          setKind(next);
          setAuth(kinds[next].auth);
          setPriv(kinds[next].priv);
        }}
        autoFocus={isNew && !kind && !forNetwork}
        required
      >
        {!shownAs && (
          <option value="" disabled>
            Choose one
          </option>
        )}
        {Object.entries(kinds).map(([value, { name }]) => (
          <option key={value} value={value}>
            {name}
          </option>
        ))}
      </SelectField>
    </div>
  );
  // For a network, Panoptes knows from its neighbors what most of them are, and nobody has to say it. It's only about the steps, so it comes with those.
  const whatItIs = !forNetwork && (
    <>
      {pick}
      {turnOn}
    </>
  );
  const fields = about && (
    <>
      {!sameVersion && <Choice
        label="How it's asked"
        name="version"
        value={version}
        onChange={(next) => setVersion(next as "v3" | "v2c")}
        options={[
          { value: "v3", label: "SNMPv3" },
          { value: "v2c", label: "SNMPv2c" },
        ]}
      />}
      {version === "v3" ? (
        <UserFields user={user} onePassword={about.onePassword} auth={auth} setAuth={setAuth} priv={priv} setPriv={setPriv} secrets={forNetwork ? secrets : undefined} setSecrets={setSecrets} />
      ) : (
        <NewSecretField label="Community string" name="community" hint={forNetwork ? "One that can only read. Whoever can listen in these networks can read it." : "One that can only read."} required />
      )}
      {forNetwork && version === "v3" && (
        <>
          {pick}
          {turnOn}
        </>
      )}
    </>
  );
  function read(field: Fields): SnmpCredentials {
    if (version === "v2c") return { version, community: field("community"), byVrf: {} };
    const authPassphrase = field("authPassphrase");
    return { version, user: field("user").trim(), auth, authPassphrase, priv, privPassphrase: about?.onePassword ? authPassphrase : field("privPassphrase") };
  }
  return { whatItIs, fields, known: kind !== undefined, version, read };
}

interface Secrets {
  user: string;
  auth: string;
  priv: string;
}

/** The commands with what's in the fields. A character that a switch could read as something else stays out of them. */
const fillIn = (commands: string, { user, auth, priv }: Secrets) => {
  const safe = (text: string, instead: string) => (/^[\w-]+$/.test(text) ? text : instead);
  return commands.replaceAll("user panoptes", `user ${safe(user, "USER")}`).replace("AUTH-PASSPHRASE", safe(auth, "AUTH-PASSPHRASE")).replace("PRIV-PASSPHRASE", safe(priv, "PRIV-PASSPHRASE"));
};

/** Shorter ones can be found by trying, by anybody who gets one message that's signed with them. */
export const longEnough = 16;

const auths = [["sha256", "SHA-256"], ["sha224", "SHA-224"], ["sha384", "SHA-384"], ["sha512", "SHA-512"], ["sha1", "SHA-1"], ["md5", "MD5, which can be broken"]] as const;
const privs = [
  ["aes128", "AES-128"],
  ["aes192", "AES-192"],
  ["aes256", "AES-256"],
  ["aes192-cisco", "AES-192, as Cisco and most others do it"],
  ["aes256-cisco", "AES-256, as Cisco and most others do it"],
  ["des", "DES, which can be broken"],
  ["none", "None. Anyone on the way can read it"],
] as const;

interface UserFieldsProps {
  user?: string;
  /** It has one password for both, and knows one protocol for each. */
  onePassword?: boolean;
  auth: string;
  setAuth(auth: string): void;
  priv: string;
  setPriv(priv: string): void;
  /** Set if they can be made up here. */
  secrets?: Secrets;
  setSecrets(secrets: Secrets): void;
}

function UserFields({ user, onePassword, auth, setAuth, priv, setPriv, secrets, setSecrets }: UserFieldsProps) {
  const name = <CodeField label="User" name="user" defaultValue={user} placeholder="panoptes" autoComplete="off" maxLength={32} required />;
  const protocols = (
    <div className="form__pair">
      <SelectField label="Authentication" name="auth" value={auth} onChange={(event) => setAuth(event.target.value)}>
        {auths.map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </SelectField>
      <SelectField label="Encryption" name="priv" value={priv} onChange={(event) => setPriv(event.target.value)}>
        {privs.filter(([value]) => !secrets || value !== "none").map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </SelectField>
    </div>
  );
  if (secrets) return <MadeUp protocols={protocols} onePassword={onePassword} secrets={secrets} setSecrets={setSecrets} />;
  if (onePassword) {
    return (
      <>
        {name}
        <NewSecretField label="Password" name="authPassphrase" hint="The one that you entered there." minLength={8} required />
      </>
    );
  }
  return (
    <>
      {name}
      {protocols}
      <NewSecretField label="Passphrase for authentication" name="authPassphrase" minLength={8} required />
      {priv !== "none" && <NewSecretField label="Passphrase for encryption" name="privPassphrase" minLength={8} required />}
    </>
  );
}

interface MadeUpProps {
  /** Where to choose them, if there's a choice. */
  protocols: ReactNode;
  onePassword?: boolean;
  secrets: Secrets;
  setSecrets(secrets: Secrets): void;
}

/** The passphrases of a login that new gear gets by itself. Whoever acts like a switch gets something to guess from, so they have to be good. */
function MadeUp({ protocols, onePassword, secrets, setSecrets }: MadeUpProps) {
  const [shown, setShown] = useState(false);
  const [own, setOwn] = useState(false);
  const { auth, priv } = secrets;
  const used = onePassword ? [auth] : [auth, priv];
  const typed = own && used.some((s) => s !== "");
  const short = typed && used.some((s) => s !== "" && s.length < longEnough);
  const field = (label: string, key: "auth" | "priv", input: string) => (
    <SecretField
      label={label}
      name={input}
      value={secrets[key]}
      shown={shown}
      onChange={(value) => {
        setOwn(true);
        setSecrets({ ...secrets, [key]: value });
      }}
    />
  );
  return (
    <>
      <CodeField label="User" name="user" value={secrets.user} onChange={(event) => setSecrets({ ...secrets, user: event.target.value })} autoComplete="off" maxLength={32} required />
      <div className="madeup">
        <button
          className="button button--quiet"
          type="button"
          onClick={() => {
            setSecrets({ ...secrets, auth: madeUpPassword(), priv: onePassword ? "" : madeUpPassword() });
            setOwn(false);
            setShown(true);
          }}
        >
          {onePassword ? "Make a password up" : "Make both up"}
        </button>
        <button className="button button--quiet" type="button" aria-pressed={shown} onClick={() => setShown(!shown)}>
          Show
        </button>
        <p>{onePassword ? "Enter it there too, and keep a copy. It isn't shown again." : "Enter them on every device, and keep a copy. They aren't shown again."}</p>
      </div>
      {onePassword ? (
        field("Password", "auth", "authPassphrase")
      ) : (
        <>
          {field("Passphrase for authentication", "auth", "authPassphrase")}
          {field("Passphrase for encryption", "priv", "privPassphrase")}
          <details className="more">
            <summary>Protocols, for gear that knows only older ones</summary>
            {protocols}
          </details>
        </>
      )}
      {typed && (
        <p role="status">
          <strong>Better let Panoptes make {onePassword ? "it" : "them"} up.</strong> A device that only acts like a switch could guess yours.
        </p>
      )}
      {short && <p role="status">With fewer than {longEnough} characters, it can be guessed.</p>}
    </>
  );
}

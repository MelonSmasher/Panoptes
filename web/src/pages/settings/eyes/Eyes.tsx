import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { Form } from "../../../parts/Form";
import { counted } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { eyesQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { EnrollmentToken, Eye } from "../data/types";
import { Loaded } from "../parts";
import { eyeWords, EyeStatusMark } from "./EyeStatusMark";
import { Until } from "./Until";
import "./eyes.css";

export const eyePath = (id: string) => `/settings/eyes/${encodeURIComponent(id)}`;

/** The collectors, and how they're doing. */
export function Eyes() {
  const api = useSettingsApi();
  return (
    <Section
      title="Eyes"
      intro="Eyes do the looking. Each one runs on a host in your networks, and reports what it finds there."
      add={{ name: "Add an eye", to: "/settings/eyes/add" }}
    >
      <Loaded query={eyesQuery(api)} what="the eyes">
        {(eyes) => {
          const [working, revoked] = [eyes.filter((e) => e.state !== "revoked"), eyes.filter((e) => e.state === "revoked")];
          return (
            <>
              {working.length > 0 ? (
                <Entries>
                  {working.map((eye) => (
                    <EyeEntry key={eye.id} eye={eye} />
                  ))}
                </Entries>
              ) : (
                <Notice
                  title="Nobody is looking"
                  actions={
                    <Link className="button" to="/settings/eyes/add">
                      Add the first eye
                    </Link>
                  }
                >
                  <p>Without an eye, no device is ever found. One is enough for a small network.</p>
                </Notice>
              )}
              <Tokens />
              {revoked.length > 0 && (
                <details className="more">
                  <summary>Revoked eyes ({revoked.length})</summary>
                  <Entries>
                    {revoked.map((eye) => (
                      <EyeEntry key={eye.id} eye={eye} />
                    ))}
                  </Entries>
                </details>
              )}
            </>
          );
        }}
      </Loaded>
    </Section>
  );
}

function EyeEntry({ eye }: { eye: Eye }) {
  const revoked = eye.state === "revoked";
  return (
    <Entry
      name={eye.name}
      past={revoked}
      mark={<EyeStatusMark state={eye.state} />}
      title={
        <Link to={eyePath(eye.id)}>
          <Untrusted text={eye.name} />
        </Link>
      }
    >
      <p>
        {eyeWords(eye.state)} at <Untrusted text={eye.site.name} />
        {!revoked && <>, with {eye.ranges === 0 ? "nothing to scan yet" : counted(eye.ranges, "range")}</>}
      </p>
      {!revoked &&
        eye.problems.map((problem) => (
          <p key={problem} className="entry__alarm">
            <Untrusted text={problem} />
          </p>
        ))}
      <p className="entry__aside">
        {revoked && eye.revoked ? (
          <>
            Shut out <Ago date={eye.revoked} />
          </>
        ) : eye.lastHeard ? (
          <>
            Heard from <Ago date={eye.lastHeard} />
          </>
        ) : (
          "Never heard from"
        )}
      </p>
    </Entry>
  );
}

/** Tokens that somebody made and hasn't used. A forgotten one is a way in. */
function Tokens() {
  const { data: tokens } = useQuery(partQuery(useSettingsApi(), "tokens"));
  if (!tokens?.length) return null;
  return (
    <Part title="Unused tokens" intro="Whoever has one of these can add an eye. They stop working after a while.">
      <Entries>
        {tokens.map((token) => (
          <TokenEntry key={token.id} token={token} />
        ))}
      </Entries>
    </Part>
  );
}

function TokenEntry({ token }: { token: EnrollmentToken }) {
  const name = token.eye ? `New keys for ${token.eye.name}` : `A new eye at ${token.site.name}`;
  return (
    <Entry name={name} actions={[{ name: "Revoke", panel: (close) => <RevokeToken token={token} name={name} close={close} /> }]}>
      <p>
        Works once, until <Until date={token.expires} />
      </p>
      <p className="entry__aside">
        Made <Ago date={token.created} />
      </p>
    </Entry>
  );
}

function RevokeToken({ token, name, close }: { token: EnrollmentToken; name: string; close: () => void }) {
  const revoke = useChange((api, id: string) => api.revokeToken(id));
  const done = useDone();
  return (
    <Form
      action="Revoke the token"
      busyAction="Revoking it…"
      danger
      onCancel={close}
      submit={async () => {
        await revoke(token.id);
        done(`Revoked the token for: ${name}.`);
        close();
      }}
    >
      <p>Nobody can use it any more. An eye that has already used it isn't affected.</p>
    </Form>
  );
}

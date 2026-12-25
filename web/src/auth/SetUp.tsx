import { Code, ConnectError } from "@connectrpc/connect";
import { NewPasswordField, TextField } from "../parts/fields";
import type { Refusal } from "../parts/useSubmit";
import { useServices } from "../services";
import { useTitle } from "../shell/useTitle";
import type { Session } from "./auth";
import { EntryForm } from "./EntryForm";

/** Creates the first user of a new installation. */
export function SetUp({ onSignIn }: { onSignIn: (session: Session) => void }) {
  const { auth } = useServices();
  useTitle("Set up");
  return (
    <EntryForm
      title="Set up"
      intro={<p>This installation is new. Set it up by creating its first user, who can then add the others.</p>}
      action="Create the administrator"
      busyAction="Setting up…"
      submit={(field) =>
        auth.setUp({
          code: field("code").trim(),
          organization: field("organization").trim(),
          username: field("username").trim(),
          password: field("password"),
        })
      }
      explain={explain}
      onSignIn={onSignIn}
    >
      <TextField label="Setup code" name="code" hint="The server writes it to its log when it starts." className="input input--code" spellCheck={false} autoCapitalize="off" required autoFocus />
      <TextField label="Organization" name="organization" autoComplete="organization" required />
      <TextField label="Username" name="username" autoComplete="username" autoCapitalize="off" spellCheck={false} required />
      <NewPasswordField label="Password" name="password" />
    </EntryForm>
  );
}

function explain(err: unknown): Refusal | undefined {
  // Whatever else is wrong, the server says it itself, such as that somebody was faster.
  if (ConnectError.from(err).code !== Code.PermissionDenied) return undefined;
  return { message: "That isn't the setup code. The server's log has the right one.", field: "code", empty: true };
}

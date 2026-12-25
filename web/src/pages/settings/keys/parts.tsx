import { CopyText } from "../../../parts/CopyText";
import { Form } from "../../../parts/Form";
import { useDone } from "../../../parts/Section";
import { Untrusted } from "../../../text/Untrusted";

interface SecretProps {
  /** What the key is for. */
  name: string;
  secret: string;
  /** A command that uses it. */
  example: string;
  exampleLabel?: string;
  close(): void;
}

/** The only time that anyone gets to see a key. */
export function Secret({ name, secret, example, exampleLabel, close }: SecretProps) {
  const done = useDone();
  return (
    <div className="stack">
      <h2>
        The key for <Untrusted text={name} />
      </h2>
      <p>Copy it now. Panoptes only keeps a hash of it, so nobody can see it again.</p>
      <CopyText label="The key" text={secret} />
      <p>To try it out:</p>
      <CopyText label={exampleLabel ?? "A request with the key"} text={example} />
      <div>
        <button
          className="button"
          type="button"
          onClick={() => {
            done(`Created the key for ${name}.`);
            close();
          }}
        >
          I've copied the key
        </button>
      </div>
    </div>
  );
}

interface RevokeProps {
  name: string;
  /** What comes of it. */
  what: string;
  revoke(): Promise<unknown>;
  close(): void;
}

export function Revoke({ name, what, revoke, close }: RevokeProps) {
  const done = useDone();
  return (
    <Form
      action="Revoke the key"
      busyAction="Revoking it…"
      danger
      onCancel={close}
      submit={async () => {
        await revoke();
        done(`Revoked the key for ${name}.`);
        close();
      }}
    >
      <p>{what} This can't be undone, but you can create another key.</p>
    </Form>
  );
}

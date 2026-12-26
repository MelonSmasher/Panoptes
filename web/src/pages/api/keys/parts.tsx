import { CopyText } from "../../../parts/CopyText";
import { Form } from "../../../parts/Form";
import { useDone } from "../../../parts/Section";
import { Untrusted } from "../../../text/Untrusted";

/** The only time that anyone gets to see a key, besides in the examples below it until the page is left. */
export function Secret({ name, secret, close }: { /** What the key is for. */ name: string; secret: string; close(): void }) {
  const done = useDone();
  return (
    <div className="stack">
      <h2>
        The key for <Untrusted text={name} />
      </h2>
      <p>Copy it now, because it's gone once you leave this page.</p>
      <CopyText label="The key" text={secret} />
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
      <p>{what} This can't be undone.</p>
    </Form>
  );
}

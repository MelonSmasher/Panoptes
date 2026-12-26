import { Code, ConnectError } from "@connectrpc/connect";
import { CodeField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { explainFailure } from "../../../parts/useSubmit";
import { Untrusted } from "../../../text/Untrusted";
import { Pivot } from "../../search/parts/Pivot";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { MacBlock } from "../data/types";
import { Loaded } from "../parts";

/** Which MAC addresses look made up, and aren't. */
export function Macs() {
  return (
    <Section
      title="MAC addresses"
      intro={
        <>
          Phones often use a random address, so <Pivot filter="randomized" value="true" label="devices with one" /> are hidden after 30 days away, and others after 90.
        </>
      }
    >
      <Loaded query={partQuery(useSettingsApi(), "network")} what="the blocks">
        {({ macBlocks }) => {
          const own = macBlocks.filter((block) => !block.builtIn);
          return (
            <>
              <Part title="Built-in address blocks" intro="Addresses that look random and aren't.">
                <Entries>
                  {macBlocks
                    .filter((block) => block.builtIn)
                    .map((block) => (
                      <BlockEntry key={block.prefix} block={block} />
                    ))}
                </Entries>
              </Part>
              <Part
                title="Your address blocks"
                intro="Addresses that your own equipment gives out, such as a cluster."
                add={{ name: "Add a block", panel: (close) => <AddBlock close={close} /> }}
              >
                {own.length > 0 && (
                  <Entries>
                    {own.map((block) => (
                      <BlockEntry key={block.prefix} block={block} />
                    ))}
                  </Entries>
                )}
              </Part>
            </>
          );
        }}
      </Loaded>
    </Section>
  );
}

function BlockEntry({ block: { prefix, note, builtIn } }: { block: MacBlock }) {
  return (
    <Entry
      name={prefix}
      title={<span className="mono">{prefix}</span>}
      actions={builtIn ? [] : [{ name: "Remove", panel: (close) => <RemoveBlock prefix={prefix} close={close} /> }]}
    >
      <p className={note ? undefined : "entry__aside"}>{note ? <Untrusted text={note} /> : "No note"}</p>
    </Entry>
  );
}

/** What the server says with these is about the block, and belongs right below it. */
const aboutPrefix = [Code.InvalidArgument, Code.AlreadyExists];

function AddBlock({ close }: { close: () => void }) {
  const add = useChange((api, prefix: string, note: string) => api.addMacBlock(prefix, note));
  const done = useDone();
  return (
    <Form
      action="Add the block"
      busyAction="Adding it…"
      onCancel={close}
      explain={(err) => (aboutPrefix.includes(ConnectError.from(err).code) ? { ...explainFailure(err), field: "prefix" } : undefined)}
      submit={async (field) => {
        const { prefix } = await add(field("prefix").trim(), field("note").trim());
        done(`Added ${prefix}. Devices there are kept like any other.`);
        close();
      }}
    >
      <CodeField
        label="How the addresses begin"
        name="prefix"
        placeholder="06:00:5e"
        hint="At least two bytes, or an address and its length, such as 02:00:5e:10:00:00/28."
        required
        autoFocus
      />
      <TextField label="Who gives them out" name="note" placeholder="The cluster in the lab" maxLength={500} />
    </Form>
  );
}

function RemoveBlock({ prefix, close }: { prefix: string; close: () => void }) {
  const remove = useChange((api, prefix: string) => api.removeMacBlock(prefix));
  const done = useDone();
  return (
    <Form
      action="Remove the block"
      busyAction="Removing it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(prefix);
        done(`Removed ${prefix}.`);
        close();
      }}
    >
      <p>Devices there are hidden after 30 days away again.</p>
    </Form>
  );
}

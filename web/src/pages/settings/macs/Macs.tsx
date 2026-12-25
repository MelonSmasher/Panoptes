import { Code, ConnectError } from "@connectrpc/connect";
import { CodeField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { explainFailure } from "../../../parts/useSubmit";
import { Notice } from "../../../shell/Notice";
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
          Phones use a randomized address to hide their real one, so <Pivot filter="randomized" value="true" label="devices that do" /> are hidden after 30 days without a sign of them, and others after 90. When one turns up again, it comes back with its history. What a cluster,
          a hypervisor or a router gives out looks just the same. List what's given out in your network, and its devices are kept like any other.
        </>
      }
      add={{ name: "Add a block", panel: (close) => <AddBlock close={close} /> }}
    >
      <Loaded query={partQuery(useSettingsApi(), "network")} what="the blocks">
        {({ macBlocks }) => {
          const own = macBlocks.filter((block) => !block.builtIn);
          return (
            <>
              {own.length > 0 ? (
                <Entries>
                  {own.map((block) => (
                    <BlockEntry key={block.prefix} block={block} />
                  ))}
                </Entries>
              ) : (
                <Notice title="None of your own yet">
                  <p>If something here gives out addresses whose second digit is 2, 6, a or e, add how they begin.</p>
                </Notice>
              )}
              <Part title="Built-in address blocks" intro="These come with Panoptes, and need no entry of yours.">
                <Entries>
                  {macBlocks
                    .filter((block) => block.builtIn)
                    .map((block) => (
                      <BlockEntry key={block.prefix} block={block} />
                    ))}
                </Entries>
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
        done(`Added ${prefix}. Each device there counts as one of yours from the next time that it's seen.`);
        close();
      }}
    >
      <CodeField
        label="How the addresses begin"
        name="prefix"
        placeholder="06:00:5e"
        hint="At least two bytes. For a block that ends within a byte, write a whole address and its length, such as 02:00:5e:10:00:00/28."
        required
        autoFocus
      />
      <TextField label="Who gives them out" name="note" placeholder="The cluster in the lab" maxLength={500} />
      <p>A device that's off right now goes by the old rule until it's seen again. If that takes more than 30 days, it's hidden until then.</p>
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
      <p>Devices there count as randomized again, each from the next time that it's seen. Then they're hidden after 30 days without a sign of them, and come back with their history.</p>
    </Form>
  );
}

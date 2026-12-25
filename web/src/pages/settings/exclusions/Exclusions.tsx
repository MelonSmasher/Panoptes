import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useDeferredValue, useState } from "react";
import { CodeField, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { Notice } from "../../../shell/Notice";
import { Mistake, type Fields } from "../../../parts/useSubmit";
import { list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Pivot } from "../../search/parts/Pivot";
import { exclusionPreviewQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Exclusion, ExclusionSettings, Named, StoppedSwitches } from "../data/types";
import { Loaded } from "../parts";
import "./exclusions.css";

/** What nothing is ever sent to. */
export function Exclusions() {
  return (
    <Section
      title="Exclusions"
      intro="Eyes never send anything to these, whatever the ranges say. They still notice what an excluded device sends by itself. A change reaches them within seconds. Only an eye that can't reach this server goes by what it last heard."
      add={{ name: "Exclude something", panel: (close) => <AddExclusion close={close} /> }}
    >
      <Loaded query={partQuery(useSettingsApi(), "network")} what="the exclusions">
        {({ exclusions, spaces }) =>
          exclusions.length > 0 ? (
            <Entries>
              {exclusions.map((exclusion) => (
                <ExclusionEntry key={exclusion.id} exclusion={exclusion} spaces={spaces} />
              ))}
            </Entries>
          ) : (
            <Notice title="Nothing is excluded">
              <p>Exclude what can't take being scanned, such as old printers, or medical and industrial equipment.</p>
            </Notice>
          )
        }
      </Loaded>
    </Section>
  );
}

function ExclusionEntry({ exclusion, spaces }: { exclusion: Exclusion; spaces: Named[] }) {
  const { cidr, space, reason } = exclusion;
  return (
    <Entry
      name={cidr}
      title={<Pivot filter="net" value={cidr} />}
      actions={[
        { name: "Edit", panel: (close) => <EditExclusion exclusion={exclusion} spaces={spaces} close={close} /> },
        { name: "Delete", panel: (close) => <DeleteExclusion exclusion={exclusion} close={close} /> },
      ]}
    >
      <p className={reason ? undefined : "entry__aside"}>{reason ? <Untrusted text={reason} /> : "Nobody said why"}</p>
      <p className="entry__aside">
        {space ? (
          <>
            In <Pivot filter="aspace" value={space.name} />
          </>
        ) : (
          "In every address space"
        )}
      </p>
    </Entry>
  );
}

function ExclusionFields({ exclusion, spaces }: { exclusion?: Exclusion; spaces: Named[] }) {
  return (
    <>
      <CodeField
        label="Address or network"
        name="cidr"
        placeholder="192.0.2.96/28"
        defaultValue={exclusion?.cidr}
        required
        autoFocus
      />
      {spaces.length > 1 && (
        <SelectField label="Where" name="space" defaultValue={exclusion?.space?.id ?? ""}>
          <option value="">In every address space</option>
          {spaces.map((space) => (
            <option key={space.id} value={space.id}>
              Only in {visible(space.name)}
            </option>
          ))}
        </SelectField>
      )}
      <TextField
        label="Why"
        name="reason"
        placeholder="Restarts when it's probed"
        defaultValue={exclusion?.reason}
        hint="For whoever wonders later."
        maxLength={500}
      />
    </>
  );
}

/**
 * Whoever excludes an address of a switch means the switch, so it says before saving which ones aren't read any more. Whoever
 * is faster than the answer has to press again.
 */
function useStops() {
  const api = useSettingsApi();
  const queries = useQueryClient();
  const [asked, setAsked] = useState({ cidr: "", spaceId: "" });
  const { cidr, spaceId } = useDeferredValue(asked);
  const { data } = useQuery(exclusionPreviewQuery(api, cidr, spaceId));
  return {
    onChange: (cidr: string, spaceId: string) => setAsked({ cidr, spaceId }),
    said: data && data.stopped.length > 0 && <Stops {...data} />,
    async confirm(now: { cidr: string; spaceId: string }) {
      if (data && now.cidr === cidr && now.spaceId === spaceId) return;
      setAsked(now);
      const { stopped } = await queries.fetchQuery(exclusionPreviewQuery(api, now.cidr, now.spaceId));
      if (stopped.length > 0) throw new Mistake("This stops something from being read. Look at it, and press again if that's what you want.");
    },
  };
}

const mostNamed = 5;

function Stops({ stopped, more }: StoppedSwitches) {
  const [first, ...others] = stopped;
  if (others.length === 0 && more === 0) {
    return (
      <p className="excludes" role="status">
        <strong>
          <Untrusted text={first!.switch.name} name /> won't be read any more{first!.address !== first!.excluded && <>, not at <span className="mono">{visible(first!.address)}</span> either</>}.
        </strong>{" "}
        What's known of it stays, and goes stale.
      </p>
    );
  }
  const rest = stopped.length - mostNamed + more;
  const names = stopped.slice(0, mostNamed).map((s) => s.switch.name);
  return (
    <p className="excludes" role="status">
      <strong>
        {stopped.length + more} switches, routers or access points won't be read any more:
      </strong>{" "}
      <Untrusted text={rest > 0 ? `${names.join(", ")} and ${rest} more` : list(names)} name />. What's known of them stays, and goes stale.
    </p>
  );
}

function AddExclusion({ close }: { close: () => void }) {
  const create = useChange((api, settings: ExclusionSettings) => api.createExclusion(settings));
  const stops = useStops();
  const done = useDone();
  return (
    <Loaded query={partQuery(useSettingsApi(), "network")} what="the address spaces">
      {({ spaces }) => (
        <Form
          action="Exclude it"
          busyAction="Excluding it…"
          onCancel={close}
          onInput={(field) => stops.onChange(field("cidr").trim(), field("space"))}
          submit={async (field) => {
            await stops.confirm({ cidr: field("cidr").trim(), spaceId: field("space") });
            const { cidr } = await create({ cidr: field("cidr").trim(), spaceId: field("space"), reason: field("reason").trim() });
            done(`Nothing is sent to ${cidr} any more, as soon as the eyes have heard about it.`);
            close();
          }}
        >
          <ExclusionFields spaces={spaces} />
          {stops.said}
        </Form>
      )}
    </Loaded>
  );
}

function EditExclusion({ exclusion, spaces, close }: { exclusion: Exclusion; spaces: Named[]; close: () => void }) {
  const update = useChange((api, id: string, settings: ExclusionSettings) => api.updateExclusion(id, settings));
  const stops = useStops();
  const done = useDone();
  // With only one address space, there's no choice to read.
  const spaceOf = (field: Fields) => (spaces.length > 1 ? field("space") : (exclusion.space?.id ?? ""));
  // What it's about already has stopped. So only another address, or another address space, is news.
  const isNews = (cidr: string, spaceId: string) => cidr !== exclusion.cidr || spaceId !== (exclusion.space?.id ?? "");
  return (
    <Form
      action="Save the exclusion"
      busyAction="Saving it…"
      onCancel={close}
      onInput={(field) => stops.onChange(isNews(field("cidr").trim(), spaceOf(field)) ? field("cidr").trim() : "", spaceOf(field))}
      submit={async (field) => {
        const spaceId = spaceOf(field);
        if (isNews(field("cidr").trim(), spaceId)) await stops.confirm({ cidr: field("cidr").trim(), spaceId });
        const { cidr } = await update(exclusion.id, { cidr: field("cidr").trim(), spaceId, reason: field("reason").trim() });
        done(`Saved ${cidr}.`);
        close();
      }}
    >
      <ExclusionFields exclusion={exclusion} spaces={spaces} />
      {stops.said}
    </Form>
  );
}

function DeleteExclusion({ exclusion, close }: { exclusion: Exclusion; close: () => void }) {
  const remove = useChange((api, id: string) => api.deleteExclusion(id));
  const done = useDone();
  return (
    <Form
      action="Delete the exclusion"
      busyAction="Deleting it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(exclusion.id);
        done(`${exclusion.cidr} isn't excluded any more.`);
        close();
      }}
    >
      <p>If {exclusion.cidr} is in a range, it's scanned from the next sweep on.</p>
    </Form>
  );
}

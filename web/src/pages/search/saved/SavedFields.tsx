import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { CheckField, TextField } from "../../../parts/fields";
import type { Fields } from "../../../parts/useSubmit";
import type { SavedSettings } from "../data/types";

/** What there is to say about a search, apart from the query. */
export function SavedFields({ settings }: { settings?: SavedSettings }) {
  const shares = mayEdit(useSession().session);
  return (
    <>
      <TextField label="Name" name="name" placeholder="New at the office" defaultValue={settings?.name} maxLength={100} required autoFocus />
      <TextField label="What it's for" name="description" defaultValue={settings?.description} maxLength={500} />
      {shares && <CheckField label="Share it with everybody" name="shared" defaultChecked={settings?.shared} hint="Alert rules can only use shared ones." />}
      <CheckField
        label="Show it on the home page"
        name="tile"
        defaultChecked={settings?.tile}
        hint={`With the number of devices that it finds.${shares ? " If it's shared, that's on everybody's." : ""}`}
      />
    </>
  );
}

export function readSaved(field: Fields, query: string): SavedSettings {
  return {
    name: field("name").trim(),
    description: field("description").trim(),
    query,
    shared: field("shared") === "on",
    tile: field("tile") === "on",
  };
}

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { CodeField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import type { Action } from "../../../parts/Panels";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { counted } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { TopBar } from "../../../shell/TopBar";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { savedQuery, useFilterIndex, useSavedChange } from "../data/queries";
import { TrendOf, useTracked } from "../parts/TrendOf";
import type { SavedSearch, SavedSettings } from "../data/types";
import { trendsQuery, useTrendsApi } from "../../trends/data/source";
import type { Trend } from "../../trends/data/types";
import { longDay } from "../../trends/days";
import { searchPath } from "../query/build";
import { Highlighted } from "../query/Highlighted";
import { QueryBar } from "../query/QueryBar";
import { readSaved, SavedFields } from "./SavedFields";

/** Every search that somebody has saved, or that came with the installation. */
export default function SavedPage() {
  const { data: searches, error, refetch } = useQuery(savedQuery(useSearchApi()));
  const tracked = useTracked();
  return (
    <div className="area">
      <TopBar>
        <QueryBar />
      </TopBar>
      <Section title="Saved searches" intro="To save another one, search for it first. The button is above its results.">
        {searches ? (
          searches.length > 0 ? (
            <Entries>
              {searches.map((search) => (
                <SavedEntry key={search.id} search={search} trend={tracked.get(search.id)} />
              ))}
            </Entries>
          ) : (
            <Notice title="Nothing is saved yet" actions={<Link to={searchPath("")}>See every device</Link>}>
              <p>Save a search that you run often, and it's one click away from then on.</p>
            </Notice>
          )
        ) : error ? (
          <ErrorNotice error={error} onRetry={() => void refetch()} />
        ) : (
          <p role="status">Loading the searches…</p>
        )}
      </Section>
    </div>
  );
}

function SavedEntry({ search, trend }: { search: SavedSearch; trend?: Trend }) {
  const { id, settings, normalized, owner, editable, alertRules, problem } = search;
  const filters = useFilterIndex();
  const { username, role } = useSession().session;
  const actions: Action[] = editable
    ? [
        { name: "Edit", panel: (close) => <EditSaved search={search} close={close} /> },
        { name: "Delete", panel: (close) => <DeleteSaved search={search} close={close} /> },
      ]
    : [];
  return (
    <Entry
      name={settings.name}
      title={
        // One that doesn't work has nothing to run, and an empty query would find every device.
        problem ? (
          <Untrusted text={settings.name} />
        ) : (
          <Link to={searchPath(normalized)}>
            <Untrusted text={settings.name} />
          </Link>
        )
      }
      actions={actions}
    >
      <p>
        <Highlighted query={settings.query} filters={filters} />
      </p>
      {settings.description && (
        <p>
          <Untrusted text={settings.description} />
        </p>
      )}
      {problem && (
        <p className="entry__alarm">
          It doesn't work any more: <Untrusted text={problem} />
        </p>
      )}
      {trend?.problem && trend.problem !== problem && (
        <p className="entry__alarm">
          It isn't counted every day any more: <Untrusted text={trend.problem} />
        </p>
      )}
      <TrendOf trend={trend} />
      <p className="entry__aside">
        {!owner ? (
          "Came with Panoptes"
        ) : settings.shared ? (
          <>
            Shared by {owner.name === username ? "you" : <Untrusted text={owner.name} />}
          </>
        ) : (
          "Only you can see it"
        )}
        {settings.tile && ", on the home page"}
        {alertRules > 0 && `, used by ${counted(alertRules, "alert rule")}`}
        {role === "admin" && settings.shared && !problem && (
          <>
            {". "}
            <Link style={{ whiteSpace: "nowrap" }} to={`/monitor/rules/add?search=${encodeURIComponent(id)}`}>
              Alert on it <span className="visually-hidden">: {visible(settings.name)}</span>
            </Link>
          </>
        )}
      </p>
    </Entry>
  );
}

function EditSaved({ search, close }: { search: SavedSearch; close: () => void }) {
  const update = useSavedChange((api, id: string, settings: SavedSettings) => api.updateSaved(id, settings));
  const done = useDone();
  return (
    <Form
      action="Save the search"
      busyAction="Saving it…"
      onCancel={close}
      submit={async (field) => {
        const { settings } = await update(search.id, readSaved(field, field("query").trim()));
        done(`Saved ${settings.name}.`);
        close();
      }}
    >
      <SavedFields settings={search.settings} />
      <CodeField label="Query" name="query" defaultValue={search.settings.query} />
    </Form>
  );
}

function DeleteSaved({ search, close }: { search: SavedSearch; close: () => void }) {
  const queries = useQueryClient();
  const trends = useQuery(trendsQuery(useTrendsApi()));
  const trend = trends.data?.trends.find((t) => t.search?.id === search.id);
  const remove = useSavedChange((api, id: string) => api.deleteSaved(id));
  const done = useDone();
  return (
    <Form
      action="Delete the search"
      busyAction="Deleting it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(search.id);
        void queries.invalidateQueries({ queryKey: ["trends"] });
        done(`Deleted ${search.settings.name}.`);
        close();
      }}
    >
      <p>{search.settings.shared ? "It's gone for everybody." : "Only you had it."} The devices that it finds aren't touched.</p>
      {trend ? (
        <p className="entry__alarm">
          {trend.firstDay ? `Its daily numbers since ${longDay(trend.firstDay)} are deleted too, and nobody can work them out again.` : "It isn't counted every day any more, either."}
        </p>
      ) : (
        !trends.data && <p className="entry__alarm">If it's counted every day, those numbers are deleted too.</p>
      )}
    </Form>
  );
}

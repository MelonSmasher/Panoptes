import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link, useLocation, useParams, useSearchParams } from "react-router";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { counted, every, list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../../search/data/context";
import { filtersQuery, savedQuery } from "../../search/data/queries";
import type { SavedSearch } from "../../search/data/types";
import { Ago } from "../../search/parts/Ago";
import { searchPath } from "../../search/query/build";
import { Loaded } from "../../settings/parts";
import { notificationsQuery, rulesQuery, useMonitorApi, useMonitorChange } from "../data/source";
import type { Rule, RuleSettings, Subscription } from "../data/types";
import { saveReadingSearch } from "./readings";
import { placeOf } from "./address";
import { Incomplete, RuleForm } from "./RuleForm";

/** Saved searches that somebody is alerted about. */
export function Rules() {
  const adding = useParams()["*"] === "add";
  const [params] = useSearchParams();
  return (
    <Section
      title="Rules"
      intro="Choose what to watch and who gets an alert."
      add={{ name: "Add a rule", panel: (close) => <AddRule searchId={params.get("search") ?? undefined} close={close} /> }}
      adding={adding}
    >
      <Loaded query={rulesQuery(useMonitorApi())} what="the rules">
        {(rules) =>
          rules.length > 0 ? (
            <Entries>
              {rules.map((rule) => (
                <RuleEntry key={rule.id} rule={rule} />
              ))}
            </Entries>
          ) : (
            <Notice title="No rules yet">
              <p>The alerts that Panoptes comes with work without a rule.</p>
            </Notice>
          )
        }
      </Loaded>
    </Section>
  );
}

function RuleEntry({ rule }: { rule: Rule }) {
  const { settings, search, checked, matches, lastMatched, problem } = rule;
  const here = useLocation().hash === `#${rule.id}`; // a message about it leads to it
  const { data: searches } = useQuery(savedQuery(useSearchApi()));
  const { data: notifications } = useQuery(notificationsQuery(useMonitorApi()));
  const query = searches?.find((s) => s.id === search.id)?.normalized;
  const to = notifications?.triggers.find((t) => t.id === rule.trigger)?.to;
  const names = to?.map((s) => notifications?.channels.find((c) => c.id === s.channelId)?.settings.name ?? s.channelId);
  return (
    <Entry
      name={settings.name}
      past={!settings.enabled}
      here={here}
      actions={[
        { name: "Edit", panel: (close) => <EditRule rule={rule} close={close} /> },
        { name: "Delete", panel: (close) => <DeleteRule rule={rule} close={close} /> },
      ]}
    >
      <p>
        {settings.mode === "new" ? "Alerts once about whatever starts to match " : `Alerts ${every(settings.repeatHours * 60)} about whatever matches `}
        <Link to={query === undefined ? "/searches" : searchPath(query)}>
          <Untrusted text={search.name} />
        </Link>
        {!settings.enabled && ". Turned off"}
      </p>
      {problem === "Waiting for readings to catch up" ? (
        <p role="status">{problem}</p>
      ) : problem && (
        <p className="entry__alarm">
          It doesn't work: <Untrusted text={problem} />
        </p>
      )}
      <Incomplete devices={rule.incomplete} />
      {names && (
        <p>
          {names.length > 0 ? (
            <>
              To <Untrusted text={list(names)} />
            </>
          ) : (
            "Nobody is told, so matches only show up under Events"
          )}
          . <Link to="/monitor/alerts">Change that</Link>
        </p>
      )}
      {settings.ignored.length > 0 && (
        <p className="entry__aside">Ignores {settings.ignored.length > 3 ? counted(settings.ignored.length, "place") : list(settings.ignored.map(placeOf))}</p>
      )}
      <p className="entry__aside">
        {checked ? (
          <>
            {counted(matches, "match", "matches")} when it last looked, <Ago date={checked} />
          </>
        ) : (
          "It hasn't looked yet"
        )}
        {lastMatched ? (
          <>
            . Last had something to alert about <Ago date={lastMatched} />
          </>
        ) : (
          ". Nothing to alert about so far"
        )}
      </p>
    </Entry>
  );
}

/** Rules can only go by shared searches. */
function WithSearches({ readings, children }: { readings?: boolean; children(searches: SavedSearch[]): ReactNode }) {
  return (
    <Loaded query={savedQuery(useSearchApi())} what="the searches">
      {(all) => {
        const shared = all.filter((s) => s.settings.shared);
        if (readings || shared.length > 0) return children(shared);
        return (
          <p>
            A rule needs a search that's saved and shared, and there's none. <Link to="/searches">Saved searches</Link>
          </p>
        );
      }}
    </Loaded>
  );
}

function AddRule({ searchId, close }: { searchId?: string; close: () => void }) {
  const { data: notifications } = useQuery(notificationsQuery(useMonitorApi()));
  const done = useDone();
  const [params] = useSearchParams();
  const search = useSearchApi();
  const client = useQueryClient();
  const filters = useQuery({ ...filtersQuery(search), staleTime: 0 });
  const readings = filters.data?.some((f) => f.name === "power");
  const create = useMonitorChange(async (api, settings: RuleSettings, channelIds: string[]) => {
    const rule = await api.createRule(settings);
    // The rule is there by now. If this fails, it's still worth more than starting over.
    const to = channelIds.map((channelId): Subscription => ({ channelId, randomized: "digest" }));
    const told = to.length === 0 || (await api.subscribe(rule.trigger, to).then(() => true, () => false));
    return { rule, told };
  });
  if (filters.isPending || (params.has("reading") && !readings && filters.isFetching)) {
    return <p role="status">Loading choices…</p>;
  }
  if (params.has("reading") && !readings) {
    return <p role="status">This reading is no longer available. <Link to="/monitor/rules">Back to rules</Link></p>;
  }
  return (
    <WithSearches readings={readings}>
      {(searches) => (
        <RuleForm
          action="Add the rule"
          busyAction="Adding it…"
          searches={searches}
          searchId={searchId}
          readings={readings}
          preset={params.get("reading")}
          channels={notifications?.channels}
          onCancel={close}
          save={async (settings, channelIds, draft) => {
            if (draft) {
              const searchId = await saveReadingSearch(search, draft);
              settings = { ...settings, searchId };
              void client.invalidateQueries({ queryKey: savedQuery(search).queryKey });
            }
            const { rule, told } = await create(settings, channelIds);
            done(told ? `Added ${rule.settings.name}.` : `Added ${rule.settings.name}, but couldn't set who's told. The alerts page can.`);
            close();
          }}
        />
      )}
    </WithSearches>
  );
}

function EditRule({ rule, close }: { rule: Rule; close: () => void }) {
  const update = useMonitorChange((api, id: string, settings: RuleSettings) => api.updateRule(id, settings));
  const done = useDone();
  return (
    <WithSearches>
      {(searches) => (
        <RuleForm
          action="Save the rule"
          busyAction="Saving it…"
          searches={searches}
          settings={rule.settings}
          onCancel={close}
          save={async (settings) => {
            await update(rule.id, settings);
            done(`Saved ${settings.name}.`);
            close();
          }}
        />
      )}
    </WithSearches>
  );
}

function DeleteRule({ rule, close }: { rule: Rule; close: () => void }) {
  const remove = useMonitorChange((api, id: string) => api.deleteRule(id));
  const done = useDone();
  return (
    <Form
      action="Delete the rule"
      busyAction="Deleting it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(rule.id);
        done(`Deleted ${rule.settings.name}.`);
        close();
      }}
    >
      <p>Nobody is alerted about it any more.</p>
    </Form>
  );
}

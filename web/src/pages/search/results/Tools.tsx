import { useQuery } from "@tanstack/react-query";
import { useContext, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { Form } from "../../../parts/Form";
import { usePanels, type Action } from "../../../parts/Panels";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { savedQuery, useFilterIndex, useSavedChange } from "../data/queries";
import type { ExportRequest, SavedSettings, SearchResult } from "../data/types";
import { NarrowsQuery } from "../parts/Pivot";
import { imagesPath, reportPath } from "../query/build";
import { readSaved, SavedFields } from "../saved/SavedFields";
import "./tools.css";

/** What can be done with the results: keep the search, take them away, break them down, or see them. */
export function Tools({ query, result, children }: { query: string; result: SearchResult; children?: ReactNode }) {
  const navigate = useNavigate();
  const admin = useSession().session.role === "admin";
  const { data: searches } = useQuery(savedQuery(useSearchApi()));
  const [justSaved, setJustSaved] = useState("");
  const saved = searches?.find((s) => s.normalized === result.parsed.normalized);
  const alertOn = (id: string) => `/monitor/rules/add?search=${encodeURIComponent(id)}`;
  const actions: Action[] = [
    ...(saved ? [] : [{ name: "Save", panel: (close: () => void) => <Save query={query} onSaved={setJustSaved} close={close} /> }]),
    // An alert goes by a shared search, so that comes first.
    ...(admin && !saved?.settings.shared
      ? [{ name: "Alert me", panel: (close: () => void) => <Save query={query} shared onSaved={(_, id) => void navigate(alertOn(id))} close={close} /> }]
      : []),
    ...(result.devices > 0 ? [{ name: "Download", panel: () => <Download query={query} result={result} /> }] : []),
  ];
  const hasImages = useFilterIndex().has("has_screenshot");
  // Those with images are fewer of them, so this narrows the search too.
  const narrows = useContext(NarrowsQuery);
  const { buttons, panel } = usePanels(actions, "the results", null, "word");
  return (
    <>
      <div className="found__do">
        {children}
        {saved && (
          <Link className="tools__saved" to="/searches">
            Saved as <Untrusted text={saved.settings.name} />
          </Link>
        )}
        {/* In the same order, whether it's saved or not. */}
        {admin && saved?.settings.shared && (
          <Link className="word" to={alertOn(saved.id)}>
            Alert me
          </Link>
        )}
        {buttons}
        {result.devices > 0 && (
          <Link className="word" to={reportPath(query)}>
            Break it down
          </Link>
        )}
        {result.devices > 0 && hasImages && (
          <Link className="word" to={imagesPath(narrows)}>
            Images
          </Link>
        )}
      </div>
      <div className="tools__panel">{panel}</div>
      <p className="visually-hidden" role="status">
        {justSaved && `Saved as ${justSaved}.`}
      </p>
    </>
  );
}

function Save({ query, shared = false, onSaved, close }: { query: string; shared?: boolean; onSaved(name: string, id: string): void; close: () => void }) {
  const save = useSavedChange((api, settings: SavedSettings) => api.save(settings));
  return (
    <Form
      action="Save the search"
      busyAction="Saving it…"
      onCancel={close}
      submit={async (field) => {
        const { id, settings } = await save({ ...readSaved(field, query), ...(shared && { shared }) });
        onSaved(settings.name, id);
        close();
      }}
    >
      {shared && <p>An alert goes by a search that's saved and shared. Give this one a name, and the next page is about the alert.</p>}
      <SavedFields settings={shared ? { name: "", description: "", query, shared: true, tile: false } : undefined} />
    </Form>
  );
}

const kinds: { per: ExportRequest["per"]; title: string; about: string }[] = [
  { per: "device", title: "Devices", about: "One row for each, with its names, addresses, vendor, site and tags" },
  { per: "service", title: "Services", about: "One row for each service that the search is about, with its port, software and banner" },
];

function Download({ query, result: { devices, exportLimit } }: { query: string; result: SearchResult }) {
  const api = useSearchApi();
  return (
    <div className="stack">
      {devices > exportLimit && (
        <p>
          The search finds {devices.toLocaleString("en")} devices. A download stops at the {exportLimit.toLocaleString("en")} that
          were seen last.
        </p>
      )}
      <dl className="tools__downloads">
        {kinds.map(({ per, title, about }) => (
          <div key={per}>
            <dt>{title}</dt>
            <dd>
              <p>{about}</p>
              {(["csv", "json"] as const).map((format) => (
                <a key={format} className="word" download={`panoptes-${per}s.${format}`} href={api.exportUrl({ query, format, per })}>
                  {format.toUpperCase()}{" "}
                  <span className="visually-hidden">of the {per}s</span>
                </a>
              ))}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

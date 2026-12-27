// Helpers for the tests of the search and device pages.

import { EditorView } from "@codemirror/view";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { createSampleLeases, LeasesSource } from "../../api/dhcpLeases";
import type { Auth } from "../../auth/auth";
import { page, renderApp, type Rendered } from "../../test/render";
import { createSampleMonitor } from "../monitor/data/sample";
import { MonitorApiProvider } from "../monitor/data/source";
import type { MonitorApi } from "../monitor/data/types";
import { createSampleSettings } from "../settings/data/sample";
import { SettingsApiProvider } from "../settings/data/source";
import type { SettingsApi } from "../settings/data/types";
import { createSampleTrends } from "../trends/data/sample";
import { TrendsApiProvider } from "../trends/data/source";
import type { TrendsApi } from "../trends/data/types";
import { SearchApiProvider } from "./data/context";
import { createSampleApi } from "./data/sample";
import type { SearchApi } from "./data/types";
import AddressPage from "./address/AddressPage";
import DevicePage from "./device/DevicePage";
import HiddenPage from "./hidden/HiddenPage";
import ImagesPage from "./images/ImagesPage";
import RangePage from "./range/RangePage";
import ReportPage from "./report/ReportPage";
import SavedPage from "./saved/SavedPage";
import SearchPage from "./SearchPage";

// jsdom has no layout, and CodeMirror measures text.
Range.prototype.getClientRects ??= () => [] as unknown as DOMRectList;
Range.prototype.getBoundingClientRect ??= () => new DOMRect();
// It also claims to be Safari, where CodeMirror asks for the selection in a roundabout way.
document.execCommand ??= () => false;

/** Renders the app at an address. Calls not given in overrides go to the sample data. */
export function renderSearch(at: string, overrides: Partial<SearchApi> = {}, auth?: Auth, trendsOverrides: Partial<TrendsApi> = {}, monitorOverrides: Partial<MonitorApi> = {}, settingsOverrides: Partial<SettingsApi> = {}): Rendered {
  const api: SearchApi = { ...createSampleApi(), ...overrides };
  // Without devices, the home page is about the settings.
  const settings: SettingsApi = { ...createSampleSettings({ empty: true }), ...settingsOverrides };
  const trends: TrendsApi = { ...createSampleTrends(), ...trendsOverrides };
  const monitor: MonitorApi = { ...createSampleMonitor({ search: api }), ...monitorOverrides };
  const leases = createSampleLeases();
  const provide = (Page: React.ComponentType) => () => (
    <SearchApiProvider value={api}>
      <SettingsApiProvider value={settings}>
        <TrendsApiProvider value={trends}>
          <MonitorApiProvider value={monitor}>
            <Page />
          </MonitorApiProvider>
        </TrendsApiProvider>
      </SettingsApiProvider>
    </SearchApiProvider>
  );
  return renderApp(
    [
      page("/", provide(SearchPage)),
      page("/device/:id/:tab?", provide(DevicePage)),
      page("/address/:ip", provide(AddressPage)),
      page("/searches", provide(SavedPage)),
      page("/range/:id", provide(() => <LeasesSource value={leases}><RangePage /></LeasesSource>)),
      page("/report", provide(ReportPage)),
      page("/images", provide(ImagesPage)),
      page("/hidden", provide(HiddenPage)),
    ],
    { at, auth },
  );
}

export function resultsFor(query: string, page = 1): string {
  return `/?${new URLSearchParams({ q: query, page: String(page) })}`;
}

/** The images on the page that aren't one of our own screenshots. There should never be any. */
export function strayImages(root: ParentNode = document): Element[] {
  return [...root.querySelectorAll("main img, article img")].filter((img) => !img.closest(".shot"));
}

/** The query bar's editor, which is in a shadow root where the usual queries don't look. */
export async function findEditor(): Promise<EditorView> {
  return waitFor(() => {
    const dom = document.querySelector(".querybar__editor")?.shadowRoot?.querySelector<HTMLElement>(".cm-editor");
    const view = dom && EditorView.findFromDOM(dom);
    if (!view) throw new Error("the query bar isn't there yet");
    return view;
  });
}

/** Replaces the query, as typing it would. */
export function type(view: EditorView, query: string) {
  act(() => {
    view.dispatch({
      changes: { from: 0, to: view.state.doc.length, insert: query },
      selection: { anchor: query.length },
      userEvent: "input.type",
    });
  });
}

/** Opens a line of the services on a device's page, as in "Port 443, http" or "Port 9, mdns, announced", and returns what's below it. */
export async function openService(name: string): Promise<HTMLElement> {
  const table = await screen.findByRole("table", { name: name.endsWith(", announced") ? "Announced services" : "Open ports" });
  const port = name.match(/^Port (\d+),/)![1]!;
  for (const button of within(table).getAllByRole("button", { name: new RegExp(`^${port}/`) })) {
    if (button.getAttribute("aria-expanded") === "false") fireEvent.click(button);
  }
  return screen.findByRole("region", { name });
}

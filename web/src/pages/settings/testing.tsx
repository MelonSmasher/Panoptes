// Helpers for the tests of the settings.

import { SearchApiProvider } from "../search/data/context";
import { createSampleApi } from "../search/data/sample";
import { fakeAuth, page, renderApp, type Rendered } from "../../test/render";
import { createSampleSettings } from "./data/sample";
import { SettingsApiProvider } from "./data/source";
import type { SettingsApi } from "./data/types";
import type { SearchApi } from "../search/data/types";
import type { Services } from "../../services";
import SettingsPage from "./SettingsPage";

interface Options {
  /** Calls that aren't here go to the sample. */
  api?: Partial<SettingsApi>;
  search?: Partial<SearchApi>;
  auth?: ReturnType<typeof fakeAuth>;
  leave?(url: string): void;
  /** Opens windows. */
  beside?: Services["beside"];
}

/** Renders the settings at an address, for an administrator unless auth says otherwise. */
export function renderSettings(at: string, { api = {}, search: searches = {}, auth, leave, beside }: Options = {}): Rendered {
  const settings: SettingsApi = { ...createSampleSettings(), ...api };
  const search: SearchApi = { ...createSampleApi(), ...searches };
  const Provided = () => (
    <SearchApiProvider value={search}>
      <SettingsApiProvider value={settings}>
        <SettingsPage />
      </SettingsApiProvider>
    </SearchApiProvider>
  );
  const nav = { label: "Settings", to: "/settings", order: 9 };
  return renderApp([page("/settings/*", Provided, nav), page("/", () => <h1>Search</h1>)], { at, auth, leave, beside });
}

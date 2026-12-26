// Helpers for the tests of the page for the API.

import "../search/testing"; // for what jsdom lacks
import { fakeAuth, page, renderApp, type Rendered } from "../../test/render";
import { SearchApiProvider } from "../search/data/context";
import { createSampleApi } from "../search/data/sample";
import type { SearchApi } from "../search/data/types";
import { createSampleSettings } from "../settings/data/sample";
import { SettingsApiProvider } from "../settings/data/source";
import type { SettingsApi } from "../settings/data/types";
import ApiPage from "./ApiPage";
import { createSamplePrograms } from "./data/sample";
import { ProgramsApiProvider } from "./data/source";
import type { ProgramsApi } from "./data/types";

interface Options {
  /** Calls that aren't here go to the sample. */
  settings?: Partial<SettingsApi>;
  programs?: Partial<ProgramsApi>;
  search?: Partial<SearchApi>;
  auth?: ReturnType<typeof fakeAuth>;
}

/** Renders the page at an address, for an administrator unless auth says otherwise. */
export function renderApi(at: string, { settings = {}, programs = {}, search = {}, auth }: Options = {}): Rendered {
  const searchApi: SearchApi = { ...createSampleApi(), ...search };
  const settingsApi: SettingsApi = { ...createSampleSettings(), ...settings };
  const programsApi: ProgramsApi = { ...createSamplePrograms(searchApi), ...programs };
  const Provided = () => (
    <SearchApiProvider value={searchApi}>
      <SettingsApiProvider value={settingsApi}>
        <ProgramsApiProvider value={programsApi}>
          <ApiPage />
        </ProgramsApiProvider>
      </SettingsApiProvider>
    </SearchApiProvider>
  );
  return renderApp([page("/api-calls", Provided, { label: "API", order: 7, only: "admin" }), page("/", () => <h1>Search</h1>, { label: "Map", order: 1 })], { at, auth });
}

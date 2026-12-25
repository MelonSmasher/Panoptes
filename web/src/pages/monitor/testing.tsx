// Helpers for the tests of the Monitor pages.

import { fakeAuth, page, renderApp, type Rendered } from "../../test/render";
import { SearchApiProvider } from "../search/data/context";
import { createSampleApi } from "../search/data/sample";
import type { SearchApi } from "../search/data/types";
import { createSampleSettings } from "../settings/data/sample";
import { SettingsApiProvider } from "../settings/data/source";
import type { SettingsApi } from "../settings/data/types";
import { createSampleMonitor } from "./data/sample";
import { MonitorApiProvider } from "./data/source";
import type { MonitorApi } from "./data/types";
import MonitorPage from "./MonitorPage";

interface Options {
  /** Calls that aren't here go to the sample. */
  api?: Partial<MonitorApi>;
  settings?: Partial<SettingsApi>;
  auth?: ReturnType<typeof fakeAuth>;
  /** Instead of the sample's own. */
  search?: SearchApi;
}

export function renderMonitor(at: string, { api = {}, settings = {}, auth, search = createSampleApi() }: Options = {}): Rendered {
  const monitor: MonitorApi = { ...createSampleMonitor({ search }), ...api };
  const network: SettingsApi = { ...createSampleSettings(), ...settings };
  const Provided = () => (
    <SearchApiProvider value={search}>
      <SettingsApiProvider value={network}>
        <MonitorApiProvider value={monitor}>
          <MonitorPage />
        </MonitorApiProvider>
      </SettingsApiProvider>
    </SearchApiProvider>
  );
  return renderApp([page("/monitor/*", Provided)], { at, auth });
}

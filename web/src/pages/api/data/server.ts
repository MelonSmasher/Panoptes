import { Code, ConnectError, createClient, type Transport } from "@connectrpc/connect";
import { fromTop } from "../../../base";
import { ProgramService } from "../../../gen/panoptes/api/v1/admin_pb";
import { callsOf, type OpenApi } from "./openapi";
import type { ProgramsApi } from "./types";

const file = fromTop("/api/v1/openapi.json");

/** A call can take 30 seconds on the server, and then it says so itself. */
const longest = 40_000;

export function serverApi(transport: Transport): ProgramsApi {
  const programs = createClient(ProgramService, transport);
  return {
    file,
    async calls(signal) {
      const response = await fetch(file, { signal });
      if (!response.ok) throw new ConnectError("the list of calls can't be read", response.status >= 500 ? Code.Unavailable : Code.Internal);
      return callsOf((await response.json()) as OpenApi);
    },
    async tryCall({ id, values, body, sees }) {
      const answer = await programs.tryCall(
        { call: id, parameters: values, body, vulnerabilities: sees.includes("vulnerabilities"), notes: sees.includes("notes"), services: sees.includes("services") },
        { timeoutMs: longest },
      );
      return {
        status: answer.status,
        json: answer.contentType.startsWith("application/json"),
        body: answer.body,
        cut: answer.cut,
        headers: Object.entries(answer.headers).map(([name, value]) => ({ name, value })),
        tookMs: answer.tookMs,
      };
    },
  };
}

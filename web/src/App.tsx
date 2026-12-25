// Before anything that has styles of its own, because those are to win.
import "./styles/base.css";
import "./shell/shell.css";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "react-router/dom";
import type { createAppRouter } from "./shell/router";
import { isTemporary } from "./api/errors";
import { Confirming } from "./auth/Confirming";
import { SessionGate } from "./auth/SessionGate";
import { ServicesProvider, type Services } from "./services";

export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 30_000,
        retry: (failures, err) => failures < 2 && isTemporary(err),
      },
    },
  });
}

interface Props {
  services: Services;
  router: ReturnType<typeof createAppRouter>;
  queries: QueryClient;
}

export function App({ services, router, queries }: Props) {
  return (
    <ServicesProvider value={services}>
      <QueryClientProvider client={queries}>
        <SessionGate>
          <RouterProvider router={router} />
          <Confirming />
        </SessionGate>
      </QueryClientProvider>
    </ServicesProvider>
  );
}

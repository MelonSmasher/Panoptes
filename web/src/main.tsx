import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App, createQueryClient } from "./App";
import { CameBack } from "./auth/CameBack";
import { arrival, tellOf } from "./auth/trips";
import { here } from "./base";
import { createServices, pageAt } from "./services";
import { registeredPages } from "./shell/pages";
import { createAppRouter } from "./shell/router";

const root = document.getElementById("root");
const { goTo, trip, only } = arrival(here(), window);
if (goTo) window.location.replace(pageAt(goTo));
if (trip && !only) tellOf(trip);
if (root && !goTo) {
  createRoot(root).render(
    <StrictMode>
      {trip && only ? (
        <CameBack trip={trip} />
      ) : (
        <App
          services={createServices()}
          router={createAppRouter(registeredPages())}
          queries={createQueryClient()}
        />
      )}
    </StrictMode>,
  );
}

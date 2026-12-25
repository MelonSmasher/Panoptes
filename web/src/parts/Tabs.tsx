import type { ReactNode } from "react";
import { NavLink } from "react-router";
import "./tabs.css";
import { useCurrentInView } from "./useCurrentInView";

export interface Tab {
  to: string;
  name: ReactNode;
  /** Set if other tabs are below this one's address. */
  end?: boolean;
}

/** The pages that belong together, as a bar across the window. On a phone, it scrolls. */
export function Tabs({ label, groups }: { label: string; groups: Tab[][] }) {
  const nav = useCurrentInView();
  return (
    <div className="tabs bleed">
    <nav ref={nav} className="tabbar" aria-label={label}>
      {groups.map((group) => (
        <ul key={group[0]!.to}>
          {group.map(({ to, name, end }) => (
            <li key={to}>
              <NavLink to={to} end={end}>
                {name}
              </NavLink>
            </li>
          ))}
        </ul>
      ))}
    </nav>
    </div>
  );
}

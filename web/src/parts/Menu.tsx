import { createContext, Fragment, useContext, useId, useState, type ReactNode } from "react";
import { NavLink, useLocation } from "react-router";
import type { Tab } from "./Tabs";
import "./menu.css";

interface MenuProps {
  label: string;
  /** What leads to the list on a phone, such as "All settings". */
  all: string;
  groups: Tab[][];
  /** What the groups are called. With twenty pages, that's what somebody looks for first. */
  names?: (string | undefined)[];
  /** What's below them. */
  foot?: ReactNode;
}

const Place = createContext<MenuProps | null>(null);

/** Gives the pages inside a way between them. Each puts it before its heading, with <Menu />. */
export const MenuProvider = Place.Provider;

/** The pages that belong together, beside the one that's open. On a phone, they're behind a bar with its name. */
export function Menu() {
  const menu = useContext(Place);
  const { pathname } = useLocation();
  const id = useId();
  // It's open for as long as somebody is on the page that they opened it on.
  const [open, setOpen] = useState<string>();
  if (!menu) return null;
  const { label, all, groups, names, foot } = menu;
  const current = groups.flat().find(({ to }) => pathname === to || pathname.startsWith(`${to}/`));
  return (
    <nav className="menu" aria-label={label}>
      <button className="menu__bar" type="button" aria-expanded={open === pathname} onClick={() => setOpen(open === pathname ? undefined : pathname)}>
        <strong>{current?.name}</strong> {all}
      </button>
      <div className={open === pathname ? "menu__groups menu__groups--open" : "menu__groups"}>
        {groups.map((group, i) => (
          <Fragment key={group[0]!.to}>
            {names?.[i] && (
              <p className="menu__name" id={`${id}-${i}`}>
                {names[i]}
              </p>
            )}
            <ul aria-labelledby={names?.[i] && `${id}-${i}`}>
              {group.map(({ to, name, end }) => (
                <li key={to}>
                  <NavLink to={to} end={end}>
                    {name}
                  </NavLink>
                </li>
              ))}
            </ul>
          </Fragment>
        ))}
        {foot}
      </div>
    </nav>
  );
}

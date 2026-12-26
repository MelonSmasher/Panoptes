import { useMutation } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState, type RefObject } from "react";
import { Link, NavLink, Outlet, ScrollRestoration, useLocation } from "react-router";
import { useSession } from "../auth/SessionGate";
import { useServices } from "../services";
import { Untrusted } from "../text/Untrusted";
import { Ocellus } from "./Ocellus";
import type { Page } from "./pages";
import { useTheme } from "./theme";
import { TopBarSlot } from "./TopBar";
import { Unheard } from "./Unheard";
import { Version } from "./Version";

/** The header, and the page under it. */
export function Frame({ pages }: { pages: Page[] }) {
  const { sample } = useServices();
  const { username, role } = useSession().session;
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  const [menu, setMenu] = useState<"pages" | "account">();
  const header = useRef<HTMLElement>(null);
  const menuId = useId();
  useClosing(header, menu !== undefined, () => setMenu(undefined));
  const links = pages
    .flatMap(({ path, nav }) => (nav && (nav.only ?? role) === role ? [{ to: path, ...nav }] : []))
    .sort((a, b) => a.order - b.order);
  const toggle = (which: "pages" | "account") => setMenu(menu === which ? undefined : which);
  return (
    <>
      <a className="skip" href="#main">
        Skip to the page
      </a>
      <header ref={header} className="header">
        <Link className="header__home" to="/" aria-label="Panoptes home">
          <Ocellus size={26} />
          <span className="loud">Panoptes</span>
        </Link>
        {sample && <span className="header__sample">Sample data</span>}
        <div className="header__slot" ref={setSlot} />
        {/* On a phone, all of it is behind the first button. Elsewhere, only the account is behind the second one. */}
        <button className="header__button header__button--pages" type="button" aria-expanded={menu === "pages"} aria-controls={menuId} aria-label="Menu" onClick={() => toggle("pages")}>
          <svg viewBox="0 0 24 18" width="24" height="18" fill="currentColor" aria-hidden="true">
            <path d="M0 0h24v4H0zM0 7h24v4H0zM0 14h24v4H0z" />
          </svg>
        </button>
        <div id={menuId} className="header__menu" data-open={menu}>
          {links.length > 0 && (
            <nav className="header__nav" aria-label="Sections">
              {links.map((link) => (
                <NavLink key={link.to} to={link.to}>
                  {link.label}
                </NavLink>
              ))}
            </nav>
          )}
          <button className="header__button header__button--account" type="button" aria-expanded={menu === "account"} aria-controls={`${menuId}-account`} onClick={() => toggle("account")}>
            <Untrusted text={username} />
          </button>
          <div id={`${menuId}-account`} className="header__account" hidden={menu === undefined}>
            <Account />
            {menu && <Version />}
          </div>
        </div>
      </header>
      <Unheard />
      <main id="main" className="main" tabIndex={-1}>
        <TopBarSlot value={slot}>
          <Outlet />
        </TopBarSlot>
      </main>
      <ScrollRestoration />
    </>
  );
}

/** Closes something that's open on Escape, on a click outside of it, and on the way to another page. */
function useClosing(inside: RefObject<HTMLElement | null>, open: boolean, close: () => void) {
  const { pathname, search } = useLocation();
  const [at, setAt] = useState(pathname + search);
  if (at !== pathname + search) {
    setAt(pathname + search);
    if (open) close();
  }
  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      close();
      inside.current?.querySelector<HTMLElement>("[aria-expanded='true']")?.focus();
    };
    const onPointer = (event: PointerEvent) => {
      if (!inside.current?.contains(event.target as Node)) close();
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("pointerdown", onPointer);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("pointerdown", onPointer);
    };
  });
}

function Account() {
  const { signOut } = useSession();
  const [theme, setTheme] = useTheme();
  const leaving = useMutation({ mutationFn: signOut });
  const other = theme === "dark" ? "light" : "dark";
  return (
    <>
      <Link to="/settings/account">Your account</Link>
      <button type="button" onClick={() => setTheme(other)}>
        Use the {other} theme
      </button>
      <button type="button" disabled={leaving.isPending} onClick={() => leaving.mutate()}>
        {leaving.isError ? "Sign out failed, try again" : "Sign out"}
      </button>
    </>
  );
}

import { createContext, useContext, type ReactNode } from "react";
import { createPortal } from "react-dom";

/** The place in the header that belongs to the page. */
export const TopBarSlot = createContext<HTMLElement | null>(null);

/** Puts a page's own controls, such as the query bar, into the header. */
export function TopBar({ children }: { children: ReactNode }) {
  const slot = useContext(TopBarSlot);
  return slot && createPortal(children, slot);
}

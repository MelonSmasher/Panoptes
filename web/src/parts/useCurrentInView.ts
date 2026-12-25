import { useEffect, useRef, type RefObject } from "react";
import { useLocation } from "react-router";

/**
 * For links in a row that scrolls when there's no room for all of them, as on a phone: brings the
 * one that's marked as the current page into the middle.
 */
export function useCurrentInView(): RefObject<HTMLElement | null> {
  const row = useRef<HTMLElement>(null);
  const { pathname } = useLocation();
  useEffect(() => {
    const element = row.current;
    if (!element) return;
    // Styles can fade its end while there's more to see. Nothing else says so on a phone.
    const mark = () => element.toggleAttribute("data-more", element.scrollWidth - element.clientWidth - element.scrollLeft > 2);
    const center = () => {
      const current = element.querySelector("[aria-current]");
      if (current) element.scrollLeft += middle(current) - middle(element);
      mark();
    };
    center();
    element.addEventListener("scroll", mark, { passive: true });
    // The links get wider when their numbers and the typeface arrive. Once somebody has moved the row, it stays.
    const observer = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(center);
    for (const part of [element, ...element.children]) observer?.observe(part);
    const leave = () => observer?.disconnect();
    element.addEventListener("pointerdown", leave, { once: true });
    element.addEventListener("wheel", leave, { once: true, passive: true });
    return () => {
      leave();
      element.removeEventListener("scroll", mark);
      element.removeEventListener("pointerdown", leave);
      element.removeEventListener("wheel", leave);
    };
  }, [pathname]);
  return row;
}

function middle(element: Element): number {
  const { left, width } = element.getBoundingClientRect();
  return left + width / 2;
}

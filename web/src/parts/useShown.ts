import { useCallback, useEffect, useRef, useState, type KeyboardEvent, type RefObject } from "react";

/**
 * Something that's chosen in one place and has its details in another, which can be far away: the page and the
 * focus go there each time, and back to where it was chosen on Escape or once it's closed.
 */
export function useShown(within: RefObject<HTMLElement | null>) {
  const [chosen, setChosen] = useState<string>();
  const from = useRef<Element | null>(null);

  const choose = useCallback((id: string) => {
    from.current = document.activeElement;
    setChosen((before) => (before === id ? undefined : id));
  }, []);

  const close = useCallback(() => {
    // Not every browser gives a button the focus when it's clicked. The one that's pressed is where this came from, too.
    const pressed = within.current?.querySelector<HTMLElement>('[aria-pressed="true"], [aria-expanded="true"]');
    const origin = from.current instanceof HTMLElement && within.current?.contains(from.current) ? from.current : pressed;
    setChosen(undefined);
    origin?.focus();
  }, [within]);

  return { chosen, choose, close };
}

/** For the element with the details. Give it a key of what's chosen, or the next one stays out of sight. */
export function useArrival(close: () => void) {
  const [element, setElement] = useState<HTMLElement | null>(null);
  useEffect(() => {
    element?.focus({ preventScroll: true });
    element?.scrollIntoView?.({ block: "nearest" });
  }, [element]);
  return {
    ref: setElement,
    tabIndex: -1,
    onKeyDown(event: KeyboardEvent) {
      if (event.key !== "Escape") return;
      event.stopPropagation();
      close();
    },
  };
}

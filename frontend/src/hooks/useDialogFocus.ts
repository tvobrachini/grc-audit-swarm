import { useEffect, type RefObject } from "react";

const FOCUSABLE = 'button:not(:disabled), input, textarea, [tabindex="0"]';

/** Keyboard handling of a modal dialog: focus goes to `initial` (by default
 * the first control), Tab stays inside, Escape closes, and focus returns to
 * what had it before. */
export function useDialogFocus(
  dialog: RefObject<HTMLElement | null>,
  close: () => void,
  initial?: RefObject<HTMLElement | null>
) {
  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    (initial?.current ?? dialog.current!.querySelector<HTMLElement>(FOCUSABLE))?.focus();
    return () => opener?.focus();
  }, [dialog, initial]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
      if (e.key !== "Tab") return;
      const items = dialog.current!.querySelectorAll<HTMLElement>(FOCUSABLE);
      const [first, last] = [items[0], items[items.length - 1]];
      const inside = dialog.current!.contains(document.activeElement);
      if (!inside || document.activeElement === (e.shiftKey ? first : last)) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [dialog, close]);
}

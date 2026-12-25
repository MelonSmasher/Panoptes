import { Code, ConnectError } from "@connectrpc/connect";
import { createContext, useRef, useState, type FormEvent } from "react";
import { describeError, isOffline } from "../api/errors";

export interface Refusal {
  message: string;
  /** The name of the field that was wrong. It gets the focus. */
  field?: string;
  /** Empties that field for the next try, as a password's has to be. */
  empty?: boolean;
}

/** Something wrong with what was typed that the form can tell without asking the server. */
export class Mistake extends Error {
  constructor(
    message: string,
    /** The name of the field that it's in. */
    readonly field?: string,
  ) {
    super(message);
  }
}

/** With these, the server's message is about what was asked for, and says what to do. */
const speaksForItself = [Code.InvalidArgument, Code.AlreadyExists, Code.FailedPrecondition, Code.NotFound, Code.Unavailable];

/** Says in a sentence or two why something didn't work. */
export function explainFailure(err: unknown): Refusal {
  if (err instanceof Mistake) return err;
  const { title, detail } = describeError(err);
  if (detail && !isOffline(err) && speaksForItself.includes(ConnectError.from(err).code)) return { message: detail };
  return { message: `${title}. ${detail}`.trim() };
}

/** Reads the form: the value of the field with a name, or every value if there can be several. */
export interface Fields {
  (name: string): string;
  all(name: string): string[];
}

/** Reads a form as it is now. */
export function readForm(form: HTMLFormElement): Fields {
  const data = new FormData(form);
  return Object.assign((name: string) => String(data.get(name) ?? ""), {
    all: (name: string) => data.getAll(name).map(String),
  });
}

/** What's wrong with one of a form's fields. It says so itself, right where it has to be repaired. */
export const WrongField = createContext<{ field: string; message: string } | null>(null);

/**
 * Sends a form, and keeps what was typed if that fails. The caller can explain a refusal better
 * than its code does.
 */
export function useSubmit(
  submit: (fields: Fields) => Promise<unknown>,
  explain?: (err: unknown) => Refusal | undefined,
) {
  const [busy, setBusy] = useState(false);
  // The button can only be switched off with the next picture. Whoever presses twice before that has pressed once.
  const sending = useRef(false);
  const [refusal, setRefusal] = useState<Refusal & { placed: boolean }>();

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (sending.current) return;
    sending.current = true;
    const form = event.currentTarget;
    const fields = readForm(form);
    setBusy(true);
    setRefusal(undefined);
    try {
      await submit(fields);
      setBusy(false);
    } catch (err) {
      const why = explain?.(err) ?? explainFailure(err);
      const field = why.field ? form.elements.namedItem(why.field) : null;
      const input = field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement || field instanceof HTMLSelectElement ? field : null;
      // A Mistake is an Error, whose message a copy of its fields wouldn't have.
      setRefusal({ message: why.message, field: why.field, placed: Boolean(input?.closest(".field")) });
      setBusy(false);
      if (why.empty && input) input.value = "";
      input?.focus();
      // A button loses the focus while it can't be pressed. Nobody should have to look for the form again.
      if (!input) setTimeout(() => document.activeElement === document.body && form.querySelector<HTMLElement>("button[type=submit]")?.focus());
    } finally {
      sending.current = false;
    }
  }

  return {
    onSubmit,
    busy,
    /** For the form as a whole. */
    error: refusal?.placed ? undefined : refusal?.message,
    /** For the field that it's about, by way of WrongField. */
    wrong: refusal?.placed ? { field: refusal.field!, message: refusal.message } : null,
  };
}

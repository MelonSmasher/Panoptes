import { cleanup, render } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import { forEachSeed } from "../test/random";
import { Untrusted } from "./Untrusted";
import { segments, visible, type TextRange } from "./untrusted";

afterEach(cleanup);

describe("visible", () => {
  test.each([
    ["plain text", "nas-01.example.com", "nas-01.example.com"],
    ["an escape sequence", "a\x1b[31mred", "a\\x1b[31mred"],
    ["a null and a bell", "\0\x07", "\\0\\x07"],
    ["line breaks and tabs", "a\r\nb\tc", "a\\r\\nb\\tc"],
    ["a C1 control", "a\x9bb", "a\\x9bb"],
    ["a right-to-left override", "invoice\u202efdp.exe", "invoice\\u202efdp.exe"],
    ["isolates and marks", "\u2066a\u2069\u200e\u200f\u061c", "\\u2066a\\u2069\\u200e\\u200f\\u061c"],
    ["zero-width characters", "n\u200ba\u200ds\u2060\ufeff", "n\\u200ba\\u200ds\\u2060\\ufeff"],
    ["a soft hyphen", "pay\u00adpal", "pay\\xadpal"],
    ["line and paragraph separators", "a\u2028b\u2029c", "a\\u2028b\\u2029c"],
    ["tag characters", "a\u{e0041}", "a\\u{e0041}"],
    ["half a surrogate pair", "a\ud83d", "a\\ud83d"],
    ["blank letters", "\u3164\u115f", "\\u3164\\u115f"],
    ["emoji held together by joiners", "\u{1f468}\u200d\u{1f469}\u200d\u{1f467} \u2764\ufe0f", "\u{1f468}\u200d\u{1f469}\u200d\u{1f467} \u2764\ufe0f"],
    ["other scripts", "принтер プリンター مكتب", "принтер プリンター مكتب"],
  ])("shows %s", (_, text, want) => {
    expect(visible(text)).toBe(want);
  });
});

describe("segments", () => {
  const marked = (text: string, ...marks: TextRange[]) =>
    segments(text, marks).map((s) => (s.marked ? `[${s.text}]` : s.text));

  test("points out ranges", () => {
    expect(marked("OpenSSH 9.6", { start: 0, end: 7 })).toEqual(["[OpenSSH]", " 9.6"]);
    expect(marked("abc", { start: 1, end: 2 })).toEqual(["a", "[b]", "c"]);
  });

  test("counts offsets in the original text, not the escaped one", () => {
    expect(marked("\x1b\x1bssh", { start: 2, end: 5 })).toEqual(["\\x1b", "\\x1b", "[ssh]"]);
  });

  test("marks an escaped character inside a range", () => {
    expect(marked("a\x00b", { start: 0, end: 3 })).toEqual(["[a]", "[\\0]", "[b]"]);
  });

  test("takes ranges that overlap, are out of order, or make no sense", () => {
    expect(marked("abcdef", { start: 3, end: 5 }, { start: 1, end: 4 })).toEqual(["a", "[bcde]", "f"]);
    expect(marked("abc", { start: 2, end: 99 })).toEqual(["ab", "[c]"]);
    expect(marked("abc", { start: 2, end: 1 }, { start: 7, end: 9 }, { start: NaN, end: 2 })).toEqual(["abc"]);
  });

  test("never cuts a character in half", () => {
    expect(marked("\u{10348}x", { start: 1, end: 3 })).toEqual(["[\u{10348}x]"]);
  });

  test("keeps line breaks and tabs when asked to, and nothing else", () => {
    const text = segments("HTTP/1.1 200 OK\r\nServer:\tx\n\r\x0b", [], { multiline: true });
    expect(text.map((s) => s.text).join("")).toBe("HTTP/1.1 200 OK\nServer:\tx\n\\r\\x0b");
  });

  test("holds for any text", () => {
    const pieces = [
      "a", "Z", "9", " ", "-", ".", "\\", "<b>", "é", "e\u0301", "名", "م", "\u{10348}", "\u{1f5a8}\ufe0f",
      "\u{1f468}\u200d\u{1f469}", "\u200d", "\ufe0f", "\n", "\r", "\t", "\0", "\x1b", "\x85", "\u202e",
      "\u2066", "\u200b", "\ud800", "\udc00", "\u{e0020}", "1\ufe0f\u20e3",
    ];
    forEachSeed((random) => {
      const text = Array.from({ length: random.below(12) }, () => random.pick(pieces)).join("");
      const marks = Array.from({ length: random.below(4) }, () => ({
        start: random.below(text.length + 3) - 1,
        end: random.below(text.length + 3) - 1,
      }));
      const multiline = random.below(2) === 0;
      const parts = segments(text, marks, { multiline });
      const shown = parts.map((s) => s.text).join("");

      expect(shown.isWellFormed()).toBe(true);
      const withoutEmoji = shown.replace(/\p{RGI_Emoji}/gv, "");
      expect(withoutEmoji).not.toMatch(multiline ? /[\p{Cf}\p{Zl}\p{Zp}]|(?![\n\t])\p{Cc}/v : /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/v);
      expect(parts.every((s) => s.text !== "")).toBe(true);

      // Marks decide what stands out, never what the text says.
      expect(shown).toBe(segments(text, [], { multiline }).map((s) => s.text).join(""));
    });
  });
});

describe("Untrusted", () => {
  test("shows markup as text", () => {
    const { container } = render(<Untrusted text={'<img src=x onerror="alert(1)"><script>alert(1)</script>'} />);
    expect(container.querySelector("img, script")).toBeNull();
    expect(container.textContent).toBe('<img src=x onerror="alert(1)"><script>alert(1)</script>');
  });

  test("keeps the direction of its text to itself", () => {
    const { container } = render(<Untrusted text="a" />);
    expect(container.firstElementChild?.tagName).toBe("BDI");
  });

  test("sets escapes apart from the same characters typed out", () => {
    const { container } = render(<Untrusted text={"\\x1b\x1b"} />);
    const escapes = container.querySelectorAll(".untrusted__escape");
    expect(container.textContent).toBe("\\x1b\\x1b");
    expect(escapes).toHaveLength(1);
  });

  test("a long name can break where people would break it, and stays the same text", () => {
    const { container } = render(<Untrusted text={"worker-07.example.com\u202eops@x"} name />);
    expect(container.innerHTML.replace(/<(?!wbr)[^>]*>/g, "")).toBe("worker-<wbr>07.<wbr>example.<wbr>com\\u202eops<wbr>@x");
    expect(container.textContent).toBe("worker-07.example.com\\u202eops@x");
  });

  test("marks what a search found", () => {
    const { container } = render(<Untrusted text="SSH-2.0-OpenSSH" marks={[{ start: 8, end: 15 }]} />);
    expect(container.querySelector("mark")?.textContent).toBe("OpenSSH");
  });
});

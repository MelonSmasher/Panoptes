import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { tellOf, type Mark } from "../../../auth/trips";
import type { Services } from "../../../services";
import { createSampleSettings } from "../data/sample";
import type { ProviderDraft, SignInSettings } from "../data/signIn";
import { renderSettings } from "../testing";
import { refusedByGoogle } from "./Provider";

const row = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

/** A window that a test speaks for. */
function aWindow() {
  const beside = vi.fn<Services["beside"]>(async (address) => void (await address()));
  const mark = (): Mark => beside.mock.lastCall![1];
  return { beside, mark, ends: (result: string) => tellOf({ ...mark(), result }) };
}

test("says which providers there are, and which address a new one needs", async () => {
  renderSettings("/settings/sign-in");
  expect((await row("Fernwood ID")).textContent).toMatch(/Entra ID, https:\/\/login\.microsoftonline\.com\/.*Roles by group: Panoptes\.Admin \(administrator\) and Panoptes\.Viewer \(viewer\)\..*6 people sign in through it/);
  const draft = await row("Partner login");
  expect(draft.textContent).toContain("it-admins gives no role until somebody allows that");
  expect(within(draft).getByRole("group", { name: "Return address" }).textContent).toContain("https://panoptes.example.com/api/v1/sign-on/return/provider_2");
  // It isn't a directory, and nobody asks it anything in between.
  expect((await row("Fernwood ID")).textContent).not.toMatch(/15 minutes|directory/);
});

test("testing one: it answers, somebody signs in there, and then it can be turned on", async () => {
  const user = userEvent.setup();
  const { beside, mark, ends } = aWindow();
  renderSettings("/settings/sign-in", { beside });
  await user.click(await screen.findByRole("button", { name: "Test Partner login" }));
  await user.click(screen.getByRole("button", { name: "Test" }));
  const go = await screen.findByRole("button", { name: "Sign in at Partner login" });
  await waitFor(() => expect(document.activeElement).toBe(go));
  await waitFor(async () => expect((await row("Partner login")).textContent).toMatch(/The provider answered .*To turn it on, test it and sign in there/));
  expect(screen.queryByRole("button", { name: "Turn on Partner login" })).toBeNull();

  await user.click(go);
  await screen.findByText(/in the other window\. After that, the result is here/);
  // Another tab's window is none of ours.
  tellOf({ id: "another", result: "tested" });
  tellOf({ ...mark(), result: "cancelled" });
  expect((await screen.findByRole("alert")).textContent).toBe("You didn't finish signing in at Partner login.");
  await user.click(screen.getByRole("button", { name: "Sign in at Partner login" }));
  await screen.findByText(/in the other window/);
  ends("tested");
  await screen.findByText(/this is Robin Fern/);
  expect(screen.queryByText(/in the other window/)).toBeNull();
  const now = await row("Partner login");
  expect(now.textContent).toContain("Passed its test");
  expect(within(now).getAllByRole("listitem").map((s) => s.textContent)).toEqual([
    expect.stringMatching(/^Look which groups you're in Warning.*none that gives a role/),
    expect.stringMatching(/^Ask you again who you are Warning/),
    expect.stringMatching(/^Ask login\.partner\.example about itself Works/),
    expect.stringMatching(/^Sign you in there Works/),
  ]);

  await user.click(screen.getByRole("button", { name: "Turn on Partner login" }));
  expect(screen.getByText("Whoever is shut out there stays signed in here for up to 12 hours.")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Turn on" }));
  await screen.findByText(/^People can sign in with Partner login now/);
});

test("what came of signing in there counts, and not only that the provider answers", async () => {
  const sample = createSampleSettings();
  const signIn = async (): Promise<SignInSettings> => {
    const all = await sample.signIn();
    const draft = all.drafts.find((d) => d.id === "draft_3") as ProviderDraft;
    return { ...all, drafts: [{ ...draft, tested: { at: new Date(), passed: true, signedIn: false }, lastTest: [{ name: "Look which groups you're in", outcome: "failed", text: "The provider doesn't say." }] }] };
  };
  renderSettings("/settings/sign-in", { api: { signIn } });
  const { textContent } = await row("Partner login");
  expect(textContent).toContain("Failed its test");
  expect(textContent).toContain("The provider doesn't say.");
  expect(screen.queryByRole("button", { name: "Turn on Partner login" })).toBeNull();
});

test("one that doesn't answer isn't a place to sign in at", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const testSignInDraft = vi.fn(async (id: string) => {
    const draft = (await sample.signIn()).drafts.find((d) => d.id === id)!;
    return { steps: [], draft: { ...draft, tested: { at: new Date(), passed: false, signedIn: false } } };
  });
  const startSignInTest = vi.fn(sample.startSignInTest);
  renderSettings("/settings/sign-in", { api: { ...sample, testSignInDraft, startSignInTest } });
  await user.click(await screen.findByRole("button", { name: "Test Partner login" }));
  await user.click(screen.getByRole("button", { name: "Test" }));
  await waitFor(() => expect(screen.queryByRole("button", { name: "Test" })).toBeNull());
  expect(screen.queryByRole("button", { name: "Sign in at Partner login" })).toBeNull();
  expect(startSignInTest).not.toHaveBeenCalled();
});

test("adding one says what each provider needs", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const createSignInDraft = vi.fn(sample.createSignInDraft);
  renderSettings("/settings/sign-in", { api: { ...sample, createSignInDraft } });
  await user.click(await screen.findByRole("button", { name: "Add a provider" }));
  expect(screen.getByText(/optional claim auth_time/)).toBeTruthy();
  expect(screen.getByLabelText<HTMLInputElement>("Address").placeholder).toBe("https://login.microsoftonline.com/your-tenant-id/v2.0");
  // Nobody is asked for a claim before there's a group that it's for.
  expect(screen.queryByLabelText("Claim with the groups")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Add a group" }));
  expect(screen.getByLabelText<HTMLInputElement>("Claim with the groups").value).toBe("roles");
  await user.selectOptions(screen.getByLabelText("Provider"), "Okta");
  expect(screen.getByLabelText<HTMLInputElement>("Claim with the groups").value).toBe("groups");

  await user.type(screen.getByLabelText("Name"), " Work ");
  await user.type(screen.getByLabelText("Address"), "https://example.okta.com");
  await user.type(screen.getByLabelText("Client ID"), "abc");
  await user.type(screen.getByLabelText("Client secret"), "correct horse");
  await user.type(screen.getByLabelText("Whoever is in"), "it-admins");
  await user.selectOptions(screen.getByLabelText("is"), "an administrator");
  await user.click(screen.getByLabelText("Allow that"));
  await user.type(screen.getByLabelText("More scopes"), "groups");
  await user.click(screen.getByRole("button", { name: "Save the draft" }));
  await screen.findByText("Saved Work. Enter its return address at the provider, and then test it.");
  expect(createSignInDraft).toHaveBeenCalledWith(
    { kind: "oidc", name: "Work", preset: "okta", issuer: "https://example.okta.com", clientId: "abc", hosts: [], scopes: ["groups"], groupsClaim: "groups", domain: "", groups: [{ id: undefined, name: "it-admins", role: "admin", administrators: true }], secretEnds: "" },
    "correct horse",
  );
  expect(within(await row("Work")).getByRole("group", { name: "Return address" })).toBeTruthy();
});

test("Google takes a domain, and nothing that it can't do", async () => {
  const user = userEvent.setup();
  const createSignInDraft = vi.fn(createSampleSettings().createSignInDraft);
  renderSettings("/settings/sign-in", { api: { createSignInDraft } });
  await user.click(await screen.findByRole("button", { name: "Add a provider" }));
  // What's in a field that nobody sees isn't sent.
  await user.click(screen.getByRole("button", { name: "Add a group" }));
  await user.type(screen.getByLabelText("Whoever is in"), "left over");
  await user.selectOptions(screen.getByLabelText("Provider"), "Google");
  expect(screen.queryByLabelText("Address")).toBeNull();
  expect(screen.queryByText("Roles by group")).toBeNull();
  expect(screen.getByText(/can't confirm changes such as making a key/)).toBeTruthy();
  await user.type(screen.getByLabelText("Name"), "Google");
  await user.type(screen.getByLabelText("Your organization's domain"), "example.com");
  await user.type(screen.getByLabelText("Client ID"), "abc");
  await user.type(screen.getByLabelText("Client secret"), "correct horse");
  await user.click(screen.getByRole("button", { name: "Save the draft" }));
  await screen.findByText(/^Saved Google\./);
  expect(createSignInDraft.mock.lastCall![0]).toMatchObject({ preset: "google", issuer: "https://accounts.google.com", domain: "example.com", groupsClaim: "", groups: [] });
});

test("a change of one that's on is a draft with what it had, and another address takes the secret again", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/sign-in");
  await user.click(await screen.findByRole("button", { name: "Edit Fernwood ID" }));
  const form = within(await screen.findByRole("group", { name: "Edit Fernwood ID" }));
  expect(form.getByLabelText<HTMLSelectElement>("Provider").value).toBe("entra");
  expect(form.getByLabelText<HTMLInputElement>("Claim with the groups").value).toBe("roles");
  await user.clear(form.getByLabelText("Client ID"));
  await user.type(form.getByLabelText("Client ID"), "other");
  await user.click(form.getByRole("button", { name: "Save the draft" }));
  expect((await form.findByRole("alert")).textContent).toMatch(/enter the client's secret again/i);
  expect(form.getByLabelText<HTMLInputElement>("Client ID").value).toBe("other");
});

test("turning one off says that keys go on, and doesn't offer to pause what nothing would wake", async () => {
  const user = userEvent.setup();
  const turnOffDirectory = vi.fn(createSampleSettings().turnOffDirectory);
  renderSettings("/settings/sign-in", { api: { turnOffDirectory } });
  await user.click(await screen.findByRole("button", { name: "Turn off Fernwood ID" }));
  expect(screen.getByText(/made 2 keys and tokens that go on working/)).toBeTruthy();
  expect(screen.queryByLabelText("Have them pause")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Turn off" }));
  await waitFor(() => expect(turnOffDirectory).toHaveBeenCalledWith("provider_1", false));
});

test("one from here takes the place of the one from the files, also while it's off", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let on = true;
  const signIn = async () => {
    const all = await sample.signIn();
    const provider = all.directories.find((d) => d.id === "provider_1")!;
    return { ...all, directories: [{ ...provider, on, settings: { ...provider.settings, issuer: all.fromFiles!.issuer } }] } as SignInSettings;
  };
  renderSettings("/settings/sign-in", { api: { signIn } });
  expect((await row("Example Login")).textContent).toContain("Not used: Fernwood ID has taken its place");
  cleanup();
  on = false;
  renderSettings("/settings/sign-in", { api: { signIn } });
  expect((await row("Example Login")).textContent).toContain("Not used");
  await user.click(screen.getByRole("button", { name: "Delete Fernwood ID" }));
  expect(screen.getByText(/^After that, people can sign in through/).textContent).toContain("Example Login");
  cleanup();
  renderSettings("/settings/sign-in");
  expect((await row("Example Login")).textContent).not.toContain("Not used");
});

test("another client ID can make strangers of everybody, and it says so before", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const drafts = async (preset: "entra" | "google" | "keycloak") => {
    const all = await sample.signIn();
    const draft = all.drafts.find((d) => d.id === "draft_3") as ProviderDraft;
    return { ...all, drafts: [{ ...draft, otherClient: 6, directory: "provider_1", tested: { at: new Date(), passed: true, signedIn: true }, settings: { ...draft.settings, preset } }] };
  };
  for (const [preset, words] of [["entra", /^6 people sign in there with another client ID now\. Entra ID calls everybody something else.*strangers here/], ["keycloak", /If the provider calls everybody something else/]] as const) {
    renderSettings("/settings/sign-in", { api: { signIn: () => drafts(preset) } });
    await user.click(await screen.findByRole("button", { name: "Turn on Partner login" }));
    expect(screen.getByText(words)).toBeTruthy();
    cleanup();
  }
  // At Google, everybody stays who they are, so there's nothing to say.
  renderSettings("/settings/sign-in", { api: { signIn: () => drafts("google") } });
  await user.click(await screen.findByRole("button", { name: "Turn on Partner login" }));
  expect(screen.queryByText(/with another client ID now/)).toBeNull();
  cleanup();
  renderSettings("/settings/sign-in", { api: { signIn: () => drafts("entra") } });
  await user.click(await screen.findByRole("button", { name: "Edit Partner login" }));
  // The address is what people are known by.
  expect(screen.getByLabelText<HTMLInputElement>("Address").readOnly).toBe(true);
  cleanup();
  // Whoever moves the one from the files here reads what to take along.
  renderSettings("/settings/sign-in");
  await user.click(await screen.findByRole("button", { name: "Add a provider" }));
  expect(screen.getByText(/^To move/).textContent).toContain("Example Login here, take the same client ID");
  expect(screen.getByLabelText<HTMLInputElement>("Address").readOnly).toBe(false);
});

test("says if Panoptes is open at another address than people are sent back to", async () => {
  const sample = createSampleSettings();
  const at = (origin: string) => async () => {
    const all = await sample.signIn();
    const returnAddress = `${origin}/api/v1/sign-on/return/x`;
    return { ...all, fromFiles: { ...all.fromFiles!, returnAddress: `${origin}/api/v1/sign-on/return` }, directories: all.directories.map((d) => ({ ...d, returnAddress: d.returnAddress && returnAddress })), drafts: all.drafts.map((d) => ({ ...d, returnAddress: d.returnAddress && returnAddress })) };
  };
  renderSettings("/settings/sign-in", { api: { ...sample, signIn: at("https://panoptes.example.com") } });
  for (const name of ["Example Login", "Fernwood ID", "Partner login"]) expect((await row(name)).textContent).toContain("To sign in with it, open Panoptes at https://panoptes.example.com, where the provider sends people back to.");
  // The changes to one that's on don't say it again.
  await userEvent.setup().click(screen.getByRole("button", { name: "Edit Fernwood ID" }));
  await screen.findByRole("group", { name: "Edit Fernwood ID" });
  expect(screen.getAllByText(/^To sign in with it, open Panoptes at/)).toHaveLength(3);
  cleanup();
  renderSettings("/settings/sign-in", { api: { signIn: at(window.location.origin) } });
  await row("Partner login");
  expect(screen.queryByText(/PANOPTES_PUBLIC_URL/)).toBeNull();
});

test("without any groups left, nobody loses their role, and it doesn't say so", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const signIn = async (): Promise<SignInSettings> => {
    const all = await sample.signIn();
    const draft = all.drafts.find((d) => d.id === "draft_3") as ProviderDraft;
    return { ...all, drafts: [{ ...draft, byGroup: 3, directory: "provider_1", tested: { at: new Date(), passed: true, signedIn: true }, settings: { ...draft.settings, groups: [] } }] };
  };
  renderSettings("/settings/sign-in", { api: { signIn } });
  await user.click(await screen.findByRole("button", { name: "Turn on Partner login" }));
  expect(screen.getByRole("button", { name: "Turn on" })).toBeTruthy();
  expect(screen.queryByText(/their role by group/)).toBeNull();
});

test("says at Google that it won't send anybody back to an address like this", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const at = (returnAddress: string) => async () => ({ ...(await sample.signIn()), fromFiles: { name: "x", issuer: "https://login.example.com", returnAddress } });
  for (const [address, says] of [["https://192.0.2.10:8443/api/v1/sign-on/return", true], ["https://panoptes.example.com/api/v1/sign-on/return", false]] as const) {
    renderSettings("/settings/sign-in", { api: { signIn: at(address) } });
    await user.click(await screen.findByRole("button", { name: "Add a provider" }));
    expect(screen.queryByText(/Google doesn't send anybody back/)).toBeNull(); // it's only about Google
    await user.selectOptions(screen.getByLabelText("Provider"), "Google");
    expect(screen.queryAllByText(/^Google doesn't send anybody back/).map((p) => p.textContent)).toEqual(says ? [expect.stringContaining("back to https://192.0.2.10:8443. Put a public name into")] : []);
    cleanup();
  }
  expect(["https://panoptes.lan:8443", "https://panoptes", "https://[2001:db8::1]:8443", "https://a.b.internal"].map(refusedByGoogle)).toEqual([true, true, true, true]);
  expect(["https://panoptes.example.com:8443", "http://localhost:3000", "https://10.example.org", "https://lan.example.com"].map(refusedByGoogle)).toEqual([false, false, false, false]);
});

test("says if a secret can't be read any more, and then takes no draft without another one", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const signIn = async (): Promise<SignInSettings> => {
    const all = await sample.signIn();
    return { ...all, directories: all.directories.map((d) => ({ ...d, secretLost: true })), drafts: all.drafts.map((d) => ({ ...d, secretLost: true })) };
  };
  renderSettings("/settings/sign-in", { api: { ...sample, signIn } });
  expect((await row("Fernwood ID")).textContent).toContain("Its client secret can't be read any more, so nobody can sign in through it.");
  const draft = await row("Partner login");
  expect(draft.textContent).toContain("Its client secret can't be read any more");
  expect(draft.textContent).not.toContain("nobody can sign in through it");
  await user.click(screen.getByRole("button", { name: "Edit Partner login" }));
  expect(screen.getByLabelText<HTMLInputElement>("Client secret").required).toBe(true);
  expect(screen.queryByText(/^Empty keeps the one/)).toBeNull();
});

const dayFromNow = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);

test("a provider says when its client secret ends, and in red once somebody should see to it", async () => {
  const sample = createSampleSettings();
  const withEnd = (secretEnds: string, on = true) => async (): Promise<SignInSettings> => {
    const all = await sample.signIn();
    return { ...all, directories: all.directories.map((d) => (d.settings.kind === "oidc" ? { ...d, on, settings: { ...d.settings, secretEnds } } : d)) };
  };
  const said = async (secretEnds: string, on = true) => {
    renderSettings("/settings/sign-in", { api: { ...sample, signIn: withEnd(secretEnds, on) } });
    const line = within(await row("Fernwood ID")).queryByText(/^Its client secret/);
    const is = line && [line.className, line.textContent];
    cleanup();
    return is;
  };
  expect(await said("")).toBeNull();
  expect(await said(dayFromNow(31))).toEqual(["entry__aside", expect.stringMatching(/^Its client secret ends on \w+ \d+(, \d+)?\.$/)]);
  expect(await said(dayFromNow(30))).toEqual(["entry__alarm", expect.stringMatching(/^Its client secret ends on [^.]*\.$/)]);
  expect(await said(dayFromNow(-1))).toEqual(["entry__alarm", expect.stringContaining("Its client secret ended on")]);
  // Nobody signs in through one that's off.
  expect(await said(dayFromNow(-1), false)).toEqual(["entry__aside", expect.stringContaining("ended on")]);
});

test("another client secret doesn't keep the day of the one before", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const updateSignInDraft = vi.fn(sample.updateSignInDraft);
  const signIn = async (): Promise<SignInSettings> => {
    const all = await sample.signIn();
    return { ...all, drafts: all.drafts.map((d) => (d.id === "draft_3" ? { ...d, settings: { ...(d as ProviderDraft).settings, secretEnds: "2027-12-24" } } : d)) };
  };
  renderSettings("/settings/sign-in", { api: { ...sample, signIn, updateSignInDraft } });
  await user.click(await screen.findByRole("button", { name: "Edit Partner login" }));
  const ends = () => screen.getByLabelText<HTMLInputElement>("The secret ends on");
  expect(ends().value).toBe("2027-12-24");
  await user.type(screen.getByLabelText("Name"), " 2");
  expect(ends().value).toBe("2027-12-24");
  await user.type(screen.getByLabelText("Client secret"), "the next one");
  expect(ends().value).toBe("");
  // What somebody says of the new one stays, whatever they type after that.
  fireEvent.change(ends(), { target: { value: "2029-01-31" } });
  await user.type(screen.getByLabelText("Client secret"), "!");
  expect(ends().value).toBe("2029-01-31");
  await user.click(screen.getByRole("button", { name: "Save the draft" }));
  await waitFor(() => expect(updateSignInDraft.mock.calls[0]?.[2]).toMatchObject({ secretEnds: "2029-01-31" }));
});

test("Google's secrets have no end to enter", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/sign-in");
  await user.click(await screen.findByRole("button", { name: "Add a provider" }));
  expect(screen.getByLabelText("The secret ends on")).toBeTruthy();
  await user.selectOptions(screen.getByLabelText("Provider"), "Google");
  expect(screen.queryByLabelText("The secret ends on")).toBeNull();
});

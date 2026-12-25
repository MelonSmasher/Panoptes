package main

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestCheck(t *testing.T) {
	t.Parallel()
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	const tiers, list = "tools/verify/tiers.json", "tools/verify/not-in-trains.txt"
	root := fstest.MapFS{
		tiers: file(`{"build": ["-race", "-tags", "integration,netns"], "tier1": ["-skip", "^Test(Integration|Netns|Measure|Soak)"], "tier2": ["-run", "^Test(Integration|Netns)"]}`),
		list:  file("# comment\n\na TestMeasureSpeed it measures\na TestGone was there once\n"),
		"a/a_test.go": file("package a\nfunc TestOne(t *testing.T) {}\nfunc FuzzOne(f *testing.F) {}\n" +
			"func TestMain(m *testing.M) {}\nfunc Testing() {}\nfunc (x) TestMethod() {}\nfunc TestMeasureSpeed(t *testing.T) {}\nfunc TestSoakLong(t *testing.T) {}\n"),
		"a/i_test.go":          file("//go:build integration && netns\n\npackage a\nfunc TestIntegrationOne(t *testing.T) {}\nfunc TestPlain(t *testing.T) {}\n"),
		"a/v_test.go":          file("//go:build vm\n\npackage a\nfunc TestVMOne(t *testing.T) {}\nfunc TestOther(t *testing.T) {}\n"),
		"a/w_windows_test.go":  file("package a\nfunc TestWindows(t *testing.T) {}\n"),
		"a/n_test.go":          file("//go:build !race\n\npackage a\nfunc TestWithoutRace(t *testing.T) {}\n"),
		"a/testdata/x_test.go": file("not Go at all"),
		"e2e/e_test.go":        file("//go:build e2e\n\npackage e2e\nfunc TestStack(t *testing.T) {}\n"),
		"b/e_test.go":          file("//go:build e2e\n\npackage b\nfunc TestElsewhere(t *testing.T) {}\n"),

		"web/src/good.test.tsx": file("test('a', () => {});\ndescribe(\"b\", () => {\n  it(`c`, () => {});\n});\n"),
		"web/src/checks.ts":     file("  test('never found', () => {});\n"),
		"web/src/page.live.tsx": file("test('played on a real server', () => {});\n"),
		"web/src/plain.ts":      file("export const test = (s: string) => /a/.test(s);\nit.next();\n"),
		"web/src/some.test.ts":  file("test.skip('later', () => {});\ndescribe.only('this', () => {});\nit.concurrent.todo('x');\n"),
		"web/node_modules/a.ts": file("test('theirs', () => {});\n"),
	}
	got, err := check(root, tiers, list)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"a/a_test.go: no tier runs TestSoakLong.",
		"a/n_test.go: no tier runs TestWithoutRace.",
		"a/v_test.go: no tier runs TestOther.",
		"a/w_windows_test.go: no tier runs TestWindows.",
		"b/e_test.go: no tier runs TestElsewhere.",
		list + ": there's no test a TestGone any more",
		"web/src/checks.ts: Vitest doesn't look",
		"web/src/page.live.tsx: no Go test runs",
		"web/src/some.test.ts: describe.only() leaves",
		"web/src/some.test.ts: it.concurrent.todo() leaves",
		"web/src/some.test.ts: test.skip() leaves",
	}
	if !slices.EqualFunc(got, want, strings.HasPrefix) {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Now one does, but no tier runs that one; and then one that a tier runs.
	for _, at := range []struct {
		file  string
		wrong bool
	}{{"//go:build vm\n\n", true}, {"", false}} {
		root["a/p_test.go"] = file(at.file + "package a\nfunc TestPlays(t *testing.T) { vitest(\"--config\", \"vitest.live.config.ts\") }\n")
		if got, err = check(root, tiers, list); err != nil {
			t.Fatal(err)
		}
		if wrong := slices.ContainsFunc(got, func(p string) bool { return strings.HasPrefix(p, "web/src/page.live.tsx") }); wrong != at.wrong {
			t.Errorf("a page's test that is run by a test with %q is a problem: %v, want %v", at.file, wrong, at.wrong)
		}
	}
	root[list] = file("a TestOne\n")
	if _, err := check(root, tiers, list); err == nil {
		t.Error("the list takes a test without a reason")
	}
	root[tiers] = file(`{"build": ["-race"], "tier1": [], "tier2": []}`)
	if _, err := check(root, tiers, list); err == nil {
		t.Error("tiers without flags pass")
	}
}

// Sets the theme before the first paint, so that a dark page never flashes white. It's a
// file of its own because the Content Security Policy allows no scripts in the page.
// src/shell/theme.ts does the rest.
try {
  if (localStorage.getItem("panoptes.theme") === "dark") {
    document.documentElement.dataset.theme = "dark";
  }
} catch {
  // Storage is blocked, so there's no choice to restore.
}

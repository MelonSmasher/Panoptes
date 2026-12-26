/**
 * The zip with the scripts of the version that runs. The server makes the same name (setupName in internal/api/setup_files.go)
 * and has no other one.
 */
export const signInZip = (version = "dev") => `panoptes-signins-${version.replace(/[^A-Za-z0-9.]+/g, "-")}.zip`;

/** Windows marks what a browser downloads, and doesn't run marked scripts. So the mark goes before they're unpacked. */
export const installCommand = (zip: string) =>
  `Unblock-File .\\${zip}; Expand-Archive .\\${zip} . -Force; .\\panoptes-signins\\Install-PanoptesSignIns.ps1`;

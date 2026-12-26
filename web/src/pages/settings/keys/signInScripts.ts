/**
 * The zip with the scripts of the version that runs. The server makes the same name (setupName in internal/api/setup_files.go)
 * and has no other one.
 */
const zipName = (folder: string, version = "dev") => `${folder}-${version.replace(/[^A-Za-z0-9.]+/g, "-")}.zip`;
export const signInZip = (version?: string) => zipName("panoptes-signins", version);
export const leaseZip = (version?: string) => zipName("panoptes-leases", version);

/** Windows marks what a browser downloads, and doesn't run marked scripts. So the mark goes before they're unpacked. */
export const installCommand = (zip: string, server: "NPS" | "DHCP" = "NPS") =>
  server === "DHCP"
    ? `Unblock-File .\\${zip} -ErrorAction Stop; Expand-Archive .\\${zip} . -Force -ErrorAction Stop; .\\panoptes-leases\\Install-PanoptesDhcpLeases.ps1`
    : `Unblock-File .\\${zip}; Expand-Archive .\\${zip} . -Force; .\\panoptes-signins\\Install-PanoptesSignIns.ps1`;

# What comes from others

These files are other people's work, changed or as they were:

| File | From | License |
|---|---|---|
| `deploy/images/chromium/apparmor-panoptes-browser`, `deploy/dev/apparmor-panoptes-netns` | Docker's AppArmor template, [moby/profiles](https://github.com/moby/profiles), changed as their first lines say | [Apache 2.0](licenses/Apache-2.0.txt) |
| `deploy/images/chromium/seccomp.json`, `deploy/dev/seccomp-netns.json` | Docker's default seccomp profile, [moby/profiles](https://github.com/moby/profiles), changed so that programs can make user namespaces | [Apache 2.0](licenses/Apache-2.0.txt) |
| `internal/api/testdata/openapi-3.1.json` | the [OpenAPI Initiative](https://spec.openapis.org/oas/3.1/schema/2022-10-07) | [Apache 2.0](licenses/Apache-2.0.txt) |
| `internal/oui/registry.txt` | the public listings of the [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/) | a list of facts |

Go modules and npm packages aren't in here. `go.mod` and `web/package.json` name them, and each has its own license.

Data that an installation downloads, such as descriptions of vulnerabilities, comes with the notices that its sources ask
for. The web UI shows them next to the data.

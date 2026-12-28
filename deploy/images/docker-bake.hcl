# Builds the production images. Run it from the top of the repository:
#   docker buildx bake -f deploy/images/docker-bake.hcl
# Any program under cmd/ can be named, to build only that:
#   CMDS=panoptes docker buildx bake -f deploy/images/docker-bake.hcl
#
# hostguard runs on the host of an eye itself. So the image panoptes-eye-host only carries it there, with its installer and the
# Compose files of the eye and the worker. This puts the same files into dist/eye-host:
#   docker buildx bake -f deploy/images/docker-bake.hcl eye-host

variable "CMDS" { default = "panoptes,panoptes-eye,panoptes-worker,panoptes-browser,panoptes-ocr,panoptes-eye-host" }
variable "PANOPTES_REGISTRY" { default = "ghcr.io/melonsmasher" }
variable "PANOPTES_VERSION" { default = "dev" }
# More tags for the same images, separated by commas.
variable "PANOPTES_ALSO" { default = "" }
variable "REVISION" { default = "" }
# What the programs say they are, on the pages and to the central services. Default: the images' tag.
variable "PANOPTES_RELEASE" { default = "" }

group "default" { targets = ["image"] }

target "image" {
  name       = cmd
  matrix     = { cmd = split(",", CMDS) }
  context    = "."
  # Two have a program of somebody else's in them, and an image of their own for that.
  dockerfile = cmd == "panoptes-browser" ? "deploy/images/chromium/Dockerfile" : cmd == "panoptes-ocr" ? "deploy/images/ocr/Dockerfile" : "deploy/images/Dockerfile"
  target     = cmd == "panoptes-browser" || cmd == "panoptes-ocr" ? "image" : cmd == "panoptes" ? "panoptes" : cmd == "panoptes-eye-host" ? "eye-host-image" : "program" # panoptes has the web UI too
  platforms  = ["linux/amd64"]
  args = {
    CMD = cmd == "panoptes-eye-host" ? "panoptes-hostguard" : cmd
    # The eye captures and sends raw packets without being root.
    FILE_CAPS = cmd == "panoptes-eye" ? "cap_net_raw=ep" : ""
    # Has the images with Debian's packages look for newer ones.
    PACKAGES_AS_OF = REVISION
    RELEASE        = PANOPTES_RELEASE != "" ? PANOPTES_RELEASE : PANOPTES_VERSION
    REVISION       = REVISION
  }
  tags = [for tag in compact(concat([PANOPTES_VERSION], split(",", PANOPTES_ALSO))) : "${PANOPTES_REGISTRY}/${cmd}:${tag}"]
  labels = {
    "org.opencontainers.image.title"    = cmd
    "org.opencontainers.image.licenses" = "AGPL-3.0-only"
    "org.opencontainers.image.source"   = "https://github.com/melonsmasher/panoptes"
    "org.opencontainers.image.version"  = PANOPTES_VERSION
    "org.opencontainers.image.revision" = REVISION
  }
}

target "eye-host" {
  context    = "."
  dockerfile = "deploy/images/Dockerfile"
  target     = "eye-host"
  platforms  = ["linux/amd64"]
  args       = { CMD = "panoptes-hostguard" }
  output     = ["type=local,dest=dist/eye-host"]
}

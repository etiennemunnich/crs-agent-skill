#!/usr/bin/env bash
# Build local stand-ins for CRS CI's ghcr.io images when ghcr.io cannot be
# pulled (blocked registry or blob host, offline mirror, air-gapped lab).
#
#   albedo      CRS's test backend, built from source with the Go version its
#               own Dockerfile uses. The Go version matters: albedo built with
#               Go >= 1.26 answers CONNECT with 404 instead of 301, which breaks
#               CRS tests 920100-4 and 920100-5 on every engine.
#   coraza-caddy Caddy + coraza-caddy built with xcaddy and the build tags the
#               coraza-crs-docker image uses, with the CRS release its bake file
#               pins under /opt/coraza (as the real image ships it), on a Debian base taken from the
#               owasp/modsecurity-crs:nginx image (it already has envsubst and
#               sed, so nothing is installed from a package mirror).
#
# The ModSecurity images (owasp/modsecurity-crs on Docker Hub) are not built here.
#
# These are stand-ins, not CI's images: the Coraza one has a different base OS.
# Pass them to crs_regression.py with --image, and say so when you report results.
#
# Usage:
#   bash scripts/build_local_engine_images.sh [--albedo-ref v0.3.0] \
#        [--coraza-docker-ref main] [--only albedo|coraza] [--work DIR] \
#        [--base-image IMAGE]   (Coraza base; pass CRS CI's digest-pinned nginx image)
#
# Prints the image tags it built, one per line:  backend=local/albedo:...  coraza-caddy=local/...
# Needs: git, go (the toolchain fetches the Go version it needs), docker.
set -euo pipefail

ALBEDO_REF="v0.3.0"
CORAZA_DOCKER_REF="main"
ONLY=""
BASE_IMAGE="owasp/modsecurity-crs:nginx"
WORK="${TMPDIR:-/tmp}/crs-local-images"

usage() { sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --albedo-ref) ALBEDO_REF="$2"; shift 2 ;;
    --coraza-docker-ref) CORAZA_DOCKER_REF="$2"; shift 2 ;;
    --only) ONLY="$2"; shift 2 ;;
    --work) WORK="$2"; shift 2 ;;
    --base-image) BASE_IMAGE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

for tool in git go docker; do
  command -v "$tool" >/dev/null 2>&1 || { echo "Error: $tool not found" >&2; exit 1; }
done

mkdir -p "$WORK"
GOBIN_DIR="$WORK/gobin"
mkdir -p "$GOBIN_DIR"

clone() { # clone <repo> <ref> <dir>: shallow clone of ref; prints the directory used
  local repo=$1 ref=$2 dir=$3
  # A branch ref (e.g. main) moves, so it is fetched again; a tag is reused.
  if [ -d "$dir/.git" ] && [ "$(cat "$dir/.crs-ref" 2>/dev/null)" = "$ref" ]; then
    if git -C "$dir" fetch -q --depth 1 origin "$ref" && git -C "$dir" checkout -q --detach FETCH_HEAD; then
      echo "$dir"
      return
    fi
  fi
  if [ -e "$dir" ]; then
    dir="$dir-$(date +%s)"
  fi
  git -c advice.detachedHead=false clone -q --depth 1 -b "$ref" "https://github.com/$repo" "$dir"
  echo "$ref" > "$dir/.crs-ref"
  echo "$dir"
}

build_albedo() {
  local src="$WORK/albedo-$ALBEDO_REF"
  src=$(clone coreruleset/albedo "$ALBEDO_REF" "$src") || exit 1
  # Go version from the first FROM line, e.g. golang:1.23.4-alpine3.19
  local gover
  gover=$(sed -n 's/^FROM golang:\([0-9][0-9.]*\).*/\1/p' "$src/Dockerfile" | head -1)
  if [ -z "$gover" ]; then
    echo "Error: could not read the Go version from albedo's Dockerfile" >&2
    exit 1
  fi
  (cd "$src" && GOTOOLCHAIN="go$gover" CGO_ENABLED=0 go build -trimpath -o "$WORK/albedo" .)
  local ctx
  ctx=$(mktemp -d "$WORK/albedo-ctx.XXXXXX")
  mkdir -p "$ctx"
  cp "$WORK/albedo" "$ctx/albedo"
  printf 'FROM scratch\nCOPY albedo /usr/bin/albedo\nENTRYPOINT ["/usr/bin/albedo"]\n' > "$ctx/Dockerfile"
  local tag="local/albedo:${ALBEDO_REF#v}-go$gover"
  docker build -q -t "$tag" "$ctx" >/dev/null
  echo "backend=$tag"
}

build_coraza() {
  local src="$WORK/coraza-crs-docker-$CORAZA_DOCKER_REF"
  src=$(clone coreruleset/coraza-crs-docker "$CORAZA_DOCKER_REF" "$src") || exit 1
  local bake="$src/docker-bake.hcl"
  local df="$src/caddy/Dockerfile"
  # Versions as the image's own bake file sets them.
  local cc_version
  cc_version=$(awk '/variable "coraza-caddy-version"/{f=1} f && /default/{gsub(/[" ]/,"",$0); sub(/default=/,"",$0); print; exit}' "$bake")
  # Caddy version from the caddy-image variable, e.g. "2.11.9@sha256:..."
  local caddy_version
  caddy_version=$(awk '/variable "caddy-image"/{f=1} f && /default/{gsub(/[" ]/,"",$0); sub(/default=/,"",$0); sub(/@.*/,"",$0); print; exit}' "$bake")
  # CRS release the image ships, e.g. 4.32.0
  local crs_version
  crs_version=$(awk '/variable "crs-version"/{f=1} f && /default/{gsub(/[" ]/,"",$0); sub(/default=/,"",$0); print; exit}' "$bake")
  local tags
  tags=$(sed -n 's/^ARG CORAZA_BUILD_TAGS="\(.*\)"/\1/p' "$df" | head -1)
  if [ -z "$cc_version" ]; then
    echo "Error: could not read coraza-caddy-version from $bake" >&2
    exit 1
  fi
  GOBIN="$GOBIN_DIR" go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
  (cd "$WORK" && XCADDY_GO_BUILD_FLAGS="-ldflags '-w -s' -trimpath -tags nobadger,nomysql,nopgx,${tags}" \
    "$GOBIN_DIR/xcaddy" build "v${caddy_version}" --output "$WORK/caddy" --with "github.com/corazawaf/coraza-caddy/v2@${cc_version}")

  # Base: the ModSecurity nginx image CRS CI pins (Debian, has envsubst and sed).
  local base="$BASE_IMAGE"
  local env_block
  # The image's ENV block; comment lines inside it carry no backslash, so skip them.
  env_block=$(awk '/^ENV \\$/{f=1} f && /^[[:space:]]*#/{next} f{print} f && !/\\$/{exit}' "$df")
  local ctx
  ctx=$(mktemp -d "$WORK/coraza-ctx.XXXXXX")
  mkdir -p "$ctx"
  cp "$WORK/caddy" "$ctx/caddy"
  cp -R "$src/src/templates" "$ctx/templates"
  cp "$src/caddy/entrypoint.sh" "$ctx/entrypoint.sh"
  cp "$src/src/bin/activate-rules.sh" "$ctx/activate-rules.sh"
  local crs_src
  crs_src=$(clone coreruleset/coreruleset "v$crs_version" "$WORK/coreruleset-v$crs_version") || exit 1
  mkdir -p "$ctx/owasp-crs"
  cp -R "$crs_src/rules" "$crs_src/plugins" "$ctx/owasp-crs/"
  cp "$crs_src/crs-setup.conf.example" "$ctx/crs-setup.conf"
  cat > "$ctx/Dockerfile" <<EOF
FROM $base
ARG CADDY_CONFIG_DIR=/config
ARG CADDY_DATA_DIR=/data
USER root
COPY caddy /usr/bin/caddy
COPY templates /templates
COPY entrypoint.sh /entrypoint.sh
COPY activate-rules.sh /opt/coraza/activate-rules.sh
COPY owasp-crs /opt/coraza/owasp-crs
COPY crs-setup.conf /opt/coraza/config/crs-setup.conf
RUN mkdir -p /opt/coraza/config /opt/coraza/rules /opt/coraza/plugins /opt/coraza/config.d \\
      /opt/coraza/rules.d /opt/coraza/overrides /opt/coraza/owasp-crs /var/log/coraza/audit \\
      /var/log/caddy /etc/caddy /config /data \\
 && chmod +x /entrypoint.sh /opt/coraza/activate-rules.sh /usr/bin/caddy
$env_block
ENTRYPOINT ["/entrypoint.sh"]
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
EOF
  local tag="local/coraza-caddy:${cc_version#v}-caddy${caddy_version}-crs${crs_version}"
  docker build -q -t "$tag" "$ctx" >/dev/null
  echo "coraza-caddy=$tag"
}

case "$ONLY" in
  ""|albedo) build_albedo ;;
esac
case "$ONLY" in
  ""|coraza) build_coraza ;;
esac

# Sealed files for a repository everyone can read (source this in a step that has checked the repository out).
# Needs in the environment: GH_TOKEN, ASSET_KEY (a secret of the repository), and python3 with `cryptography`.
#   assets DEST NAME...   take NAME from the release `targets` (kept there sealed, as NAME.enc) and open it at DEST/NAME
#   seal FILE             seal FILE in place: FILE is replaced by FILE.enc
#   sealdir DIR OUT       make OUT.enc: DIR packed as a tar, sealed
assets_by_tag() {     # the assets of the release with that tag: "name url" a line
  local repo="$1" tag="$2" id
  gh api --paginate "repos/$repo/releases/tags/$tag" --jq '.assets[] | "\(.name) \(.url)"' 2>/dev/null
}

assets_by_id() {      # the same through the list of releases: the listing by tag stays minutes stale after an upload
  local repo="$1" tag="$2" id
  id=$(gh api --paginate "repos/$repo/releases" --jq ".[] | select(.tag_name == \"$tag\") | .id" 2>/dev/null | head -n 1)
  [ -n "$id" ] && gh api --paginate "repos/$repo/releases/$id/assets?per_page=100" --jq '.[] | "\(.name) \(.url)"' 2>/dev/null
}

assets() {
  local dest=$1 n; shift
  local repo="${GITHUB_REPOSITORY:-Demonic1594/rea-apk-runner}" url try
  mkdir -p "$dest"
  for n in "$@"; do
    # The asset's API address by its name, then the bytes. Two listings and a patience of four minutes: on 21 Dec 2026
    # `gh release download --pattern` and the listing by tag did not show an asset for minutes after its upload
    # (53 assets on the release), while the same commands worked from a developer's machine; the listing by the
    # release's id was current.
    url=""
    for try in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do
      url=$( { assets_by_tag "$repo" targets; assets_by_id "$repo" targets; } 2>"$dest/.assets.err" | awk -v n="$n.enc" '$1 == n { print $2; exit }')
      if [ -n "$url" ]; then break; fi
      if [ "$try" = 1 ]; then
        echo "assets: the listings of $repo/releases do not give the address of $n.enc yet (gh $(gh --version | head -n 1)); what the API answered, and what gh release sees:"
        head -c 600 "$dest/.assets.err"; echo
        gh api "repos/$repo/releases/tags/targets" --jq '.assets | length' 2>&1 | head -n 3
        gh release view targets -R "$repo" --json assets --jq '.assets | length' 2>&1 | head -n 3
      fi
      [ "$try" = 17 ] || { echo "assets: $n.enc is not there yet (look $try of 17) - waiting 15 s"; sleep 15; }
    done
    if [ -z "$url" ]; then
      gh release download targets --pattern "$n.enc" -D "$dest" --clobber
    else
      gh api -H "Accept: application/octet-stream" "$url" > "$dest/$n.enc"
    fi
    python3 tools/assetcrypt.py decrypt "$dest/$n.enc" "$dest/$n" && rm -f "$dest/$n.enc"
  done
}
seal() {
  python3 tools/assetcrypt.py encrypt "$1" "$1.enc" && rm -f "$1"
}
sealdir() {
  tar -C "$(dirname "$1")" -cf "$(basename "$1").tar" "$(basename "$1")" && python3 tools/assetcrypt.py encrypt "$(basename "$1").tar" "$2.enc"
  rm -f "$(basename "$1").tar"
}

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
  local repo="${GITHUB_REPOSITORY:-Demonic1594/rea-apk-runner}" url try stem listing
  mkdir -p "$dest"
  for n in "$@"; do
    # The asset's API address by its name, then the bytes. Two listings and a patience of two minutes: on 21 Dec 2026
    # `gh release download --pattern` and the listing by tag did not show an asset for minutes after its upload
    # (53 assets on the release), while the same commands worked from a developer's machine; the listing by the
    # release's id was current. (The same day two builds waited four minutes each for a name that was never there:
    # inputs_asset is the whole file name, kawaii-build-inputs-fixNN.tar.gz - the lookups below say so at once.)
    url=""
    for try in 1 2 3 4 5 6 7 8 9; do
      # The whole listing into a variable first, then filtered: piping straight into `awk { exit }` races the
      # still-writing `gh api --paginate` of assets_by_tag/assets_by_id against awk's early exit, which can
      # SIGPIPE it (26 Dec 2026, ghidra.yml against a 53-asset release: exit 141, no output at all).
      listing=$( { assets_by_tag "$repo" targets; assets_by_id "$repo" targets; } 2>"$dest/.assets.err" )
      url=$(printf '%s\n' "$listing" | awk -v n="$n.enc" '$1 == n { print $2; exit }')
      if [ -n "$url" ]; then break; fi
      if [ "$try" = 1 ]; then
        stem="${n%%.*}"
        echo "assets: the listings of $repo/releases do not give the address of $n.enc (gh $(gh --version | head -n 1)); the assets whose name contains \"$stem\":"
        printf '%s\n' "$listing" | awk -v s="$stem" 'index($1, s) { print "        " $1 }' | sort -u | head -n 8
        echo "        ($(printf '%s\n' "$listing" | cut -d" " -f1 | sort -u | wc -l) assets on the release in all; what the API answered when a listing failed, if it did:)"
        head -c 400 "$dest/.assets.err"; echo
      fi
      [ "$try" = 9 ] || { echo "assets: $n.enc is not there yet (look $try of 9) - waiting 15 s"; sleep 15; }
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

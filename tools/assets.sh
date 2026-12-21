# Sealed files for a repository everyone can read (source this in a step that has checked the repository out).
# Needs in the environment: GH_TOKEN, ASSET_KEY (a secret of the repository), and python3 with `cryptography`.
#   assets DEST NAME...   take NAME from the release `targets` (kept there sealed, as NAME.enc) and open it at DEST/NAME
#   seal FILE             seal FILE in place: FILE is replaced by FILE.enc
#   sealdir DIR OUT       make OUT.enc: DIR packed as a tar, sealed
assets() {
  local dest=$1 n; shift
  local repo="${GITHUB_REPOSITORY:-Demonic1594/rea-apk-runner}" url
  mkdir -p "$dest"
  for n in "$@"; do
    # the asset's API address by its name (the REST listing, every page), then the bytes: on 21 Dec 2026 `gh release
    # download --pattern` answered "no assets match the file pattern" in the workflow for every asset, a minute after an
    # upload (51 assets on the release by then), while the same command worked from a developer's machine
    url=$(gh api --paginate "repos/$repo/releases/tags/targets" --jq ".assets[] | select(.name == \"$n.enc\") | .url" 2>"$dest/.assets.err" | head -n 1)
    if [ -n "$url" ]; then
      gh api -H "Accept: application/octet-stream" "$url" > "$dest/$n.enc"
    else
      echo "assets: the listing of $repo/targets did not give the address of $n.enc with this token (gh $(gh --version | head -n 1)); what the API answered, and what gh release sees:"
      head -c 600 "$dest/.assets.err"; echo
      gh api "repos/$repo/releases/tags/targets" --jq '.assets | length' 2>&1 | head -n 3
      gh release view targets -R "$repo" --json assets --jq '.assets | length' 2>&1 | head -n 3
      gh release download targets --pattern "$n.enc" -D "$dest" --clobber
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

# Sealed files for a repository everyone can read (source this in a step that has checked the repository out).
# Needs in the environment: GH_TOKEN, ASSET_KEY (a secret of the repository), and python3 with `cryptography`.
#   assets DEST NAME...   take NAME from the release `targets` (kept there sealed, as NAME.enc) and open it at DEST/NAME
#   seal FILE             seal FILE in place: FILE is replaced by FILE.enc
#   sealdir DIR OUT       make OUT.enc: DIR packed as a tar, sealed
assets() {
  local dest=$1 n; shift
  mkdir -p "$dest"
  for n in "$@"; do
    gh release download targets --pattern "$n.enc" -D "$dest" --clobber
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

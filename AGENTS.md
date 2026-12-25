# Operator notes (agent-facing)

This repo exists because the controlling environment is an Android/PRoot box:
aarch64, Node v24.22.3 usable, a JVM that starts (`/usr/bin/javac`, `/usr/bin/java`: JDK 17; checked 17 Dec and
25 Dec 2026 -- the Kawaii build's Java is compiled and its JVM tests run at home in a minute, `HANDOFF.md` 19zzb),
no Docker.
Heavy REA work (JADX Android analysis, native engines) must run on GitHub Actions here.

`GH_TOKEN` in the environment is already authenticated (account Demonic1594, scopes
include repo + workflow). Work from a checkout of this repo or use `gh -R`.

## Standing up a local copy

```sh
gh repo clone Demonic1594/rea-apk-runner /workspace/rea-apk-runner
```

## Dispatch

```sh
gh workflow run analyze.yml -R Demonic1594/rea-apk-runner \
  -f apk_url='<url>' \
  -f commands='rea inspect-android-package {apk} --evidence_output "$PWD/out/pkg.evidence.json"'
gh run watch -R Demonic1594/rea-apk-runner $(gh run list -R Demonic1594/rea-apk-runner --workflow=analyze.yml --limit 1 --json databaseId -q '.[0].databaseId')
gh run download -R Demonic1594/rea-apk-runner --name rea-results -D results
```

- Multi-line `commands`: pass with `$'...\n...'` or write a file and use `-F cmdfile="$(cat f)"` — gh accepts `-f key="$(cat file)"`.
- APK from the phone: seal it (see "The repository is public" above), then
  `gh release upload targets App.apk.enc --clobber` and `-f release_asset=App.apk`: the workflow
  takes `App.apk.enc` from the release and opens it.
- Evidence bundles land in the artifact under `out/`. Logs per command: `out/NN-*.log`.

## The workflows

- `analyze.yml` — JADX/Android analysis (`release_asset`/`apk_url`/`commands`, `{apk}` placeholder)
- `delta-dump.yml` — a dump build of Delta (2.750.2046-03): the APK with the shim of `engine-analysis/delta` in the
  place of its packed engine library, which writes the engine to storage once it is unpacked on the phone
  (`engine-analysis/delta/README.md`: what the user does, where the files land, the dump's format). Its input `engine`
  names another engine packed the way Delta's is (`engines/<name>/exports.txt`: first use Kawaii 2.0.0 and 2.0.1),
  with `keep_licence=0`. `lookdump.py INFO|AT|FIND|DIFF` is the first look at the dumps, `undump.py` writes one
  back as a library file.
- `kawaii-build.yml` — the application build of Kawaii, the vendor's 1.9.1 to 2.0.2, from the sealed inputs
  (`HANDOFF.md` section 5: what it does, how it is dispatched, the licence-only builds of 2.0.x).
- `dex-smali.yml` — one dex file of a vendor APK (`asset`, sealed on `targets`; `dex`; `tag`) disassembled on the runner,
  the smali tree returned sealed as the artifact `smali-<tag>` (2 min). For a NEW vendor build: its tree at home, and the
  patches of `classes4.dex` (`patch_nokey.py`) are written against it in seconds (`HANDOFF.md` 19w); the Java of the
  build compiles and its tests run on this box (`HANDOFF.md` 19zzb).
- `ghidra.yml` — native `.so` via REA's Ghidra provider (`{so}`/`{apk}` placeholders,
  `lib_path` picks the library inside the APK; Ghidra 12.2 pinned by URL+size on Temurin JDK 25, rea-agents 7.2.0: rea-agents@latest
  asked for Ghidra >= 12.2 on 18 Dec and the run failed with "provider is unavailable"; Ghidra 12.2
  asks for JDK 25: "Update JAVA_HOME to the root of a 64-bit full JDK 25 or newer installation")

Ghidra addresses seen so far in the injected `libzstd-jni-1.5.7-6.so`:
URL string `0x17e757`, key routine `FUN_00c583ac`, packed `JNI_OnLoad` `0x8ca184`.

## On-device REA (no Java needed)

`npm i -g rea-agents` then these run locally: `inspect-apk-signature`,
`inspect-flutter-application` (static APK parsing), ELF/binary-hardening tools,
`project-android-application-graph` on an extracted APK.
Anything that errors with a Java/JADX prerequisite → send to the runner instead.

## The repository is public (since 2026-12-11): secrets and sealed files

Nothing that is not for everyone is in the repository, in its history, or in its Actions.

- **Secrets of the Actions** (Settings -> Secrets and variables -> Actions): `KEYSTORE_DEBUG`, `KEYSTORE_DEBUG2`,
  `KEYSTORE_DEBUG3`, `KEYSTORE_DEBUG4` (the signing keys, base64), `KEYSTORE_STORE_PASS`, `KEYSTORE_ALIAS`,
  `KAWAII_ANDROID_ID` (the device id presented to the vendor; the default of authz-192.yml's `android_id`), and
  `ASSET_KEY` (the key of the sealed files). Use them through `${{ secrets.NAME }}` in `env:`: a secret is masked
  in the logs; a variable, or an input's default, is not.
- **Sealed files**: the release `targets` holds only `NAME.enc` files, made with `tools/assetcrypt.py` (the
  vendor's APKs, the build inputs, the emulator's inputs, the memory captures). A workflow takes them with
  `source tools/assets.sh` and `assets DEST NAME...` (downloads `NAME.enc`, opens it at `DEST/NAME`), and
  publishes with `seal FILE` (FILE becomes FILE.enc; releases keep `.enc` files) or `sealdir DIR OUT` (the
  artifact `OUT.enc`). To add or replace an asset from the phone:

      export ASSET_KEY="$(cat <the copy of the key kept outside the repository>)"
      python3 tools/assetcrypt.py encrypt NAME NAME.enc && gh release upload targets NAME.enc --clobber

  and to read what a run published: download the `.enc` (artifact or release) and run
  `python3 tools/assetcrypt.py decrypt FILE.enc FILE`. Artifacts that are not sealed hold logs only.
- **A private copy**: `Demonic1594/rea-apk-runner-private` keeps the whole history from before (branch
  `backup-before-scrub-2026-12-11`, with the keys and the device id) and the releases with the clear files
  (`targets`, `kawaii-vm`, `vm-lab`, `vm-lab2`). Nothing in this repository needs it.
- **Logs are public**: no workflow may print a secret, the content of a sealed file, an account or a device id;
  the emulator's outputs (memory) are published only sealed.

## Rules

- Do not commit APKs or evidence to the repo; artifacts and releases only.
- Keep the JADX jar version + SHA pinned in the workflow; update together per
  REA's `src/android/JadxRelease.ts`. rea-agents is pinned to 7.2.0 in both workflows, with Ghidra 12.2 and the
  JADX engine 0.8.0: move the three pins together. A pin that lags shows in the failed step's log as a
  `remediation.action` that names the expected version (18 Dec: `Expected engine 0.8.0; JAR reported 0.7.1`,
  `Install a Ghidra 12.x (>=12.2) release`).
- If a run fails, read the failed step's log (`gh run view --log-failed`) before
  changing anything.

## Where the work stands

`HANDOFF.md` (root) is the handoff of 15 Dec 2026, brought up to date on 25 Dec: what exists (the 1.9.4 build and
its 29 stubs), where every file is (the releases of this repository and of the private one, the phone), the rules the
user has set, and the path to a new vendor version. Its section 11 is where Kawaii 2.0.1 (the target from 20 Dec)
stands, its sections 19s-19v the licence of 2.0.x without the vendor's server (a captured sign-in replayed as data;
the engine at one fixed address, not achieved there yet), its section 19w the vendor's 2.0.2 (23 Dec: ported on its
Java side, the capture build 33 on the phone), and its sections 19za-19zzb the engine of 2.0.2 got round, 23-25 Dec:
the engine at a fixed address, the sign-in and the script executions replayed from one capture (builds 46 to 82),
ANY script through the queue (80), the marks of a queue left to the engine's script thread (81: 31 of 31 presses
run), and build 83 -- the user's list: no toast, the licence card says a year, a keep-alive toggle and picture-in-picture
in the native UI's settings (19zzb, 19zzc say what is on the phone and what waits).
run; 19zzb says what is on the phone and what waits). Read it before
`engine-analysis/REPORT-vm-of-the-engine.md`.

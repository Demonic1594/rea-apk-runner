# Operator notes (agent-facing)

This repo exists because the controlling environment is an Android/PRoot box:
aarch64, Node v24.22.3 usable, **no working JVM** (HotSpot cannot start), no Docker.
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
- APK from the phone: `gh release upload targets /path/App.apk` (release tag `targets`,
  create once with `gh release create targets App.apk --title targets`), then
  `-f release_asset=App.apk`. Repo `targets/` dir works for <50 MB APKs.
- Evidence bundles land in the artifact under `out/`. Logs per command: `out/NN-*.log`.

## Two workflows

- `analyze.yml` — JADX/Android analysis (`release_asset`/`apk_url`/`commands`, `{apk}` placeholder)
- `ghidra.yml` — native `.so` via REA's Ghidra provider (`{so}`/`{apk}` placeholders,
  `lib_path` picks the library inside the APK; Ghidra 12.1.4 pinned by URL+size)

Ghidra addresses seen so far in the injected `libzstd-jni-1.5.7-6.so`:
URL string `0x17e757`, key routine `FUN_00c583ac`, packed `JNI_OnLoad` `0x8ca184`.

## On-device REA (no Java needed)

`npm i -g rea-agents` then these run locally: `inspect-apk-signature`,
`inspect-flutter-application` (static APK parsing), ELF/binary-hardening tools,
`project-android-application-graph` on an extracted APK.
Anything that errors with a Java/JADX prerequisite → send to the runner instead.

## Rules

- Do not commit APKs or evidence to the repo; artifacts and releases only.
- Keep the JADX jar version + SHA pinned in the workflow; update together per
  REA's `src/android/JadxRelease.ts`.
- If a run fails, read the failed step's log (`gh run view --log-failed`) before
  changing anything.

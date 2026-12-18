# rea-apk-runner

Remote execution runner for [REA (Reverse Engineer Anything)](https://github.com/morluto/rea)
on GitHub Actions, for analyses that cannot run on the phone (no JVM, aarch64 PRoot):

- `inspect-android-package`, `search-android-classes`, `inspect-android-class`,
  `inspect-android-method`, `trace-android-references`, `inspect-android-jni-bindings`
  (headless JADX engine + full JDK, x64)

The runner is `ubuntu-24.04` (x64) with Temurin 21 (full JDK), Node 24, `rea-agents`
from npm, and the pinned `jadx-headless-mcp-0.8.0-all.jar` engine
(SHA-256 `4b9a01c2...a2372`, verified on every run per REA's Android guide:
rea-agents 7.2.0 expects engine 0.8.0 and refuses 0.7.1; the pin follows REA's `android/JadxRelease.js`).

## Dispatch an analysis

```sh
gh workflow run analyze.yml \
  -f apk_url='https://example.com/App.apk' \
  -f commands='rea inspect-android-package {apk} --evidence_output "$PWD/out/pkg.evidence.json"'
gh run watch           # or: gh run list --workflow=analyze.yml --limit 1
gh run download --name rea-results -D results
```

`{apk}` in each command line is replaced with the resolved APK path.
One command per line; all lines run even if an earlier one fails; everything
under `out/` comes back as the `rea-results` artifact (30-day retention).

## Getting the APK onto the runner

| Method | Input | Good for |
|---|---|---|
| Any http(s) URL | `apk_url` | quick tests, public releases |
| This repo's `targets` release asset | `release_asset=<filename>` | large APKs (up to 2 GB) |
| Committed in the repo | `apk_path=targets/App.apk` | small APKs (<50 MB) |
| Committed in the repo | none needed | newest `targets/*.apk` is auto-picked |

Uploading a big APK:

```sh
gh release create targets App.apk --title targets   # first time
gh release upload targets App.apk                   # subsequent
gh workflow run analyze.yml -f release_asset=App.apk
```

Pushing any change under `targets/**` also triggers a default run
(`rea doctor`, package inspection, `MainActivity` class search).

## Useful commands

```text
rea doctor
rea inspect-android-package {apk} --evidence_output "$PWD/out/pkg.evidence.json"
rea search-android-classes {apk} <substring>
rea inspect-android-class {apk} com.example.Foo
rea inspect-android-method {apk} com.example.Foo onCreate
rea trace-android-references {apk} com.example.Foo
rea trace-android-references {apk} com.example.Foo --method-name onCreate
rea inspect-android-jni-bindings {apk} --query '{"class_name":"com.example.Native","method_names":["nInit"]}' --detail summary --evidence_output "$PWD/out/jni.evidence.json"
rea inspect-apk-signature {apk}
```

R8/ProGuard builds: add `--mapping-path /abs/path/mapping.txt` (absolute path required).

For slow cold loads (large multidex APKs) the workflow already sets
`REA_JADX_OPERATION_TIMEOUT_MS=600000` and `REA_JADX_HEAP_MIB=8192`.

## Native analysis (Ghidra)

`ghidra.yml` runs REA's Ghidra provider (12.2, pinned by URL+size; REA 7.2.0,
which needs 12.2 or newer) on a `.so`
extracted from the APK. Defaults target the injected `libzstd-jni-1.5.7-6.so`;
override with `lib_path`. Commands use `{so}` (extracted library) and `{apk}`:

```sh
gh workflow run rea-ghidra -R Demonic1594/rea-apk-runner \
  -f lib_path='lib/arm64-v8a/libzstd-jni-1.5.7-6.so' \
  -f commands='rea decompile {so} 0xc583ac --provider ghidra'
gh run download -R Demonic1594/rea-apk-runner --name rea-ghidra-results -D g
```

A 14 MB lib analyzes in a few minutes; a 100 MB+ lib can take the full 120-min
job budget.

## Notes

- Private repo; Actions minutes on free tier are ~2,000/month. A default run takes ~2–4 min.
- Local (on-device) REA works for the no-Java static tools (`inspect-apk-signature`,
  Flutter provenance, ELF/binary-hardening, PE, etc.) after `npm i -g rea-agents`.
  Anything needing a JVM or x64 native tools goes through this runner.
- Extending later: Ghidra/IDA providers for `lib/*.so` decompilation can be added
  as another workflow; REA's built-in static ELF tools cover the cheap questions first.

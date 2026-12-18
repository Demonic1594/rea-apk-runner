# The dump shim of Delta

Delta (2.750.2046-03) keeps its engine in `lib/arm64-v8a/libzstd-jni-1.5.7-6.so`, the file Roblox's own code loads as
the compression library zstd-jni. The engine is packed: 19,661 functions encrypted in 11.8 MB, made plain by an
obfuscated initialiser when the library is loaded. To read the engine (its key system, or what Delta-C changed in it)
it has to be taken out of a running process.

## What the shim does

A dump build is the APK as it is, with two files changed in `lib/arm64-v8a/`:

- `libzstd-jni-1.5.7-6.so` is now the shim (`shim.c`, a few KB);
- the engine itself is `libzstd-jni-1.5.7-6.real.so`.

When the app loads "its" library, the shim loads the real one (the unpacker runs there), fills the table its generated
forwarders jump through (one per function the engine exports: `forwarders.S`, `names.h`, from `exports.txt`), starts a
thread, and calls the engine's `JNI_OnLoad` with the arguments it was given. The thread writes the engine's mapped memory
to storage 1.5 s and 30 s after the load. Nothing of the app's Java side is touched.

The build is signed with the key the user's other builds carry (`debug2`): Delta's package is `com.roblox.client`, the
same as Kawaii's, so the dump build installs over a Kawaii build, and a Kawaii build installs back over it.

## Build one

The APK has to be on the release `targets`, sealed (`seal FILE` in `tools/assets.sh` uploads it as `FILE.enc`). Then:

```
gh workflow run delta-dump.yml -R Demonic1594/rea-apk-runner \
  -f release_asset='Delta-2.750.2046-03-unmodified.apk' -f out_name='delta-2.750.2046-03-dump' -f tag='delta'
gh run download RUN -R Demonic1594/rea-apk-runner --name delta-dump-build -D DIR
```

The artifact holds `out_name.apk.enc` (sealed). For Delta-C: `release_asset='Delta-2.750.2046-03-patched.apk'`,
`out_name='delta-c-2.750.2046-03-dump'`, `tag='delta-c'` (the tag keeps the two builds' files apart).

`build.sh <ndk> <output .so> [tag]` builds the shim alone and refuses it unless it exports exactly `exports.txt`.
To regenerate `forwarders.S` and `names.h` (a new Delta with other exports): put the names in `exports.txt`
(`readelf --dyn-syms -W lib.so | awk 'NR>3 && $7 != "UND" && $8 != "" {sub(/@.*/, "", $8); print $8}' | sort -u`),
then `gen_forwarders.py`.

## On the phone

The user installs the build and starts the app; the engine is loaded at once (the app asks for the access to all
files at its start). The files are in the first of these directories the app can write:

- `/sdcard/KawaiiDebug/delta-dump/` (the usual one),
- `/sdcard/Delta/Internals/Cache/delta-dump/`,
- the app's own directories (always writable, but a reader on the phone may not reach them).

`engine-<tag>-t1.dmp`, `engine-<tag>-t30.dmp`, `maps-<tag>-t1.txt`, `maps-<tag>-t30.txt`, `<tag>-log.txt`. The log
also goes to logcat under the tag `DeltaDump`. Then the user puts their usual build back.

## The dump's format

A header of 1056 bytes, then for each loadable segment its memory as it is mapped:

```
char magic[8]        "DELTADMP"
u32 version          1
u32 nseg
u64 base             the engine's load address
u64 when_ms          CLOCK_REALTIME in milliseconds
char name[256]       the engine's path as it is mapped
{ u64 vaddr, memsz, filesz, flags } seg[24]    as in the program headers; vaddr is relative to base
```

followed by `memsz` bytes for segment 0, then segment 1, and so on. A page the kernel would not read is written as
zeros and counted in the log. The code segment is the one with the execute flag (1): in the file it was encrypted; in
the dump it is what the engine runs.

# The capture build

A copy of `work/kawaii-nokey/mini/` (`minihook.c`, `capture.c`, `build.sh`), which lives outside git because
that work directory holds large local state. The build inputs tarball on the release `targets`
(`kawaii-build-inputs.tar.gz`) carries the same files; the workflow `kawaii-build.yml` builds them.

## What it does

`minihook.so` stands in for the instrumentation library of the Kawaii APK and does one thing: the packed
engine's `openat` of its own APK is sent to a copy of the original APK (`KawaiiDebug/base-original.apk`),
so the engine's start-up call reads genuine bytes. The wrapper is found by its eight instruction words
(it is not at the same offset in every build of the engine).

`capture.c` is included at the end of `minihook.c` and runs **only** while the file
`/storage/emulated/0/KawaiiDebug/capture` exists. It saves, for the emulator, the state of the thread that
enters one of the licence natives of the engine:

Why a process died (build 14): the hook catches the six fatal signals for a moment and writes what is known to
`minihook.log` (`CRASH: signal ...` with the address, the instruction and the thread) before it calls the handler that was
there with the same signal (Android's dialog and tombstone as before; a line is a crash only when nothing follows it, since
the runtime recovers its own null checks that way too). Java's uncaught exceptions go to `nokey.log` from
`NoKey.watchCrashes()`. `test/crashlog_test.sh` runs the hook's part of it on this machine.


- `capture-out/engine-<pid>/zstd.<offset>.<perms>.<size>.bin` and `maps.txt` beside them: the engine's whole
  memory as the emulator's code image (written at the first native call, with the patched words restored; one
  directory per process: the image holds absolute addresses of its own);
- `capture-out/cap-<pid>-<n>-<name>.ctx.json`: the registers at the entry (`x0..x30`, `pc`, `sp`, `nzcv`,
  `tpidr_el0`), the thread, the time, the engine's load address;
- `-stack000`: the thread's whole stack; `-dataNNN`: the engine's writable memory; `-heapNNN`: the rest
  of the process's readable memory that is not code (the Java memory, both native heaps, the stacks, the
  data of the libraries; only pages that are in memory; `-heapmaps.txt` lists the mappings looked at),
  once at the first call of `nativeBeginAuthorization`, `nativeAuthorize`, `nativeAuthorizationValid`
  and `nativeInstall` (the install call writes into memory that no earlier call had touched).
  The copy is taken on the thread that entered the native and written by another thread. The memory is
  read with `process_vm_readv`, not `memcpy`: while the capture runs the other threads of the application
  go on changing the mappings, and the first build with the fast copy died on the phone at the first
  sign-in. A page that cannot be read is left as zero and counted in `minihook.log`.

Natives caught (the first 6 calls of each): `nativeBeginAuthorization`, `nativeAuthorize`,
`nativeAuthorizationValid`, `nativeInstall`, `nativeBootstrap`, `nativeSuspendExpiredAuthorization`,
`nativeRevokeAuthorization`. They are found by name through the dynamic section of the engine's file; the
image that runs is the one in whose memory the symbol table is where that section says it is.

A native's first instruction is replaced by a branch to a 128-byte record next to the engine
(`stp x16, x17, [sp, #-16]! ; ldr x16, <record> ; ldr x17, <stub> ; br x17`); the stub saves every
register, calls `captureNative`, restores everything and resumes at the displaced instruction and then at
where the native would have gone. Progress is in `KawaiiDebug/minihook.log` (`capture: ...`).

## Build

On the runner (the NDK is needed; there is no compiler on the phone):

```
gh workflow run kawaii-build.yml -f variant="mini" -f patch_sets="signedin" -f skip_test=true -f key=debug2 -f version=1.9.2
```

## Without a compiler

`ccheck.py FILE.c` is what can be checked on the phone: the syntax (pycparser), every format string
against its arguments, and that every identifier is declared in an enclosing scope before its use - the
two errors the first two builds hit. The hand-encoded instructions of the record and of the stub are
decoded with capstone.

## In the emulator

```
ctx.py <stem> --profile 1.9.2 --dumps <dir with dump-b4 = capture-out/engine-<pid>> --maps capture-out/engine-<pid>/maps.txt \
       --call <engine offset of the native> --keep-args ...
```

The Java memory pieces are mapped a window at a time when first touched, the same memory under the plain
address and under the tagged one (Java references carry a tag in the top byte).

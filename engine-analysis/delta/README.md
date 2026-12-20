# The dump shim of Delta

Delta (2.750.2046-03) keeps its engine in `lib/arm64-v8a/libzstd-jni-1.5.7-6.so`, the file Roblox's own code loads as
the compression library zstd-jni. The engine is packed: 19,661 functions encrypted in 11.8 MB, made plain by an
obfuscated initialiser when the library is loaded. To read the engine (its key system, or what Delta-C changed in it)
it has to be taken out of a running process.

## What the shim watches

The engine is obfuscated afresh at every build and keeps its text encrypted: it cannot be read, only watched. It calls
the library through one table of slots, and the shim points the slots of 30 watched imports at its own functions, which
note the call in `<build>-log.txt` and do what the engine asked for:

- **the clock**: `CLOCK_REALTIME`, `gettimeofday`, `time` give the phone's time plus a shift (`shift` in
  `/sdcard/KawaiiDebug/delta-trace/`), and held: see below. Each place in the engine that reads the clock is written
  down (the first three times, then one in five hundred), as `clock: ... from E+0x...`. The clocks that measure
  durations (`CLOCK_MONOTONIC`, …) are left alone. A wait until an absolute moment (`pthread_cond_timedwait`: on the
  phone's clock, whatever the engine was told) is moved with the engine's clock, so that it lasts what the engine meant.
  A clock read through `syscall()` by number is moved the same way, and a clock the engine looks up by name (`dlsym`)
  is given the shim's function.
- **the engine's own calls to the kernel** (while the file `raw-syscalls` of the trace exists): part of the engine does
  not ask the library. It holds about 90 obfuscated stubs that put the number of a call in a register and go to the
  kernel with one instruction (`svc #0`); the clock in the corner of its window is read so, and it kept the real time
  while every read through the library was held. The shim exchanges each of those single instructions for a jump to a
  relay it writes on a page next to the engine: the relay saves every register, makes the call, shows it to the shim
  (a clock that was read is moved as the engine's clock; a file that is touched is written down: `raw:` lines), and
  puts everything back as the call left it. The old word and the new are each a whole instruction, so the exchange is
  safe while the engine's threads run.
- **files**: `open`, `fopen`, `stat`, `lstat`, `mkdir`, `unlink`, `remove`, `rename`, `readlink`: the path, the result,
  and where in the engine it was asked (`E+0x...`: the address of the call in the engine).
- **the network**: `getaddrinfo`, `socket`, `connect`, `sendto`, `recvfrom`: whom, never what (the engine ciphers it).
- **the key service, answered**: the engine's connections to the service's addresses are led to the shim's stand-in on
  the loopback, which asks the real service once for each kind of request, keeps the answers and gives them again
  (`stand-in:` lines; below).
- **what the engine logs** (`__android_log_vprint`), the **properties** it asks of the system (names only: a property
  can name the phone), and **how it leaves**: `exit`, `_exit`, `abort`, and the syscalls `kill`, `tgkill`, `ptrace`, with
  the engine's return addresses up the chain of frame pointers.

## What a dump build is

The APK as it is, with:

- `lib/arm64-v8a/libzstd-jni-1.5.7-6.so` the shim (`shim.c`, about 60 KB);
- the engine itself as `lib/arm64-v8a/libzstd-jni-1.5.7-6.real.so`;
- the application renamed in its manifest (`rename.py`): by default to `com.roblox.delta`.

When the app loads "its" library, the shim loads the real one (the unpacker runs there), fills the table its generated
forwarders jump through (one per function the engine exports: `forwarders.S`, `names.h`, from `exports.txt`), starts a
thread, and calls the engine's `JNI_OnLoad` with the arguments it was given. The thread writes the engine's mapped memory
to storage: 0.3 s and 2 s after the load, then 30 s after the first that worked. Nothing of the app's Java is touched.

The rename makes the build another application. Delta's package is `com.roblox.client` — Roblox's client's, and the
Kawaii builds' — so without it a dump build can only be installed *over* a Kawaii build (with the same signing key), and
a Kawaii build can only be put back by uninstalling first (its version number is the lower: Android refuses the
downgrade). As `com.roblox.delta` it installs beside it and touches nothing of it; so it is signed with the dump builds' own key,
not with the user's. What the rename changes is in the manifest alone:
the package, eight authorities of providers and two names of permissions (unique on a phone), and a task affinity if
one is written. The classes keep their names (the manifest writes them in full), and the code has the package name as a
value in three places only: checks of the *calling* app's name in two of Roblox's providers.

## Build one

The APK has to be on the release `targets`, sealed (`seal FILE` in `tools/assets.sh` uploads it as `FILE.enc`). Then:

```
gh workflow run delta-dump.yml -R Demonic1594/rea-apk-runner \
  -f release_asset='Delta-2.750.2046-03-unmodified.apk' -f out_name='delta-2.750.2046-03-dump' -f tag='delta'
gh run download RUN -R Demonic1594/rea-apk-runner --name delta-dump-build -D DIR
```

The artifact holds `out_name.apk.enc` (sealed). For Delta-C: `release_asset='Delta-2.750.2046-03-patched.apk'`,
`out_name='delta-c-2.750.2046-03-dump'`, `tag='delta-c'` (the tag keeps the two builds' files apart),
`package='com.roblox.deltac' label='Delta-C dump'`: its own package, beside the other, and `keep_licence='0'`: that
build only traces).

Inputs `package` (default `com.roblox.delta`; empty keeps `com.roblox.client`), `label` (default `Delta dump`: the app's
own name is Roblox, so the dump builds are told apart from it on the screen) and `signing` (default `deltadump`:
the one key of the dump builds, kept sealed on the release as `deltadump-key.tar.gz.enc`, so that every dump build
installs over the one before it and what the user granted the app stays granted; `throwaway` for a key made on the
runner and gone with it;
`debug2` is the key of the user's Kawaii builds, and only for a build with the APK's own package). The runner reads the
signed build back with `aapt2 dump badging` and refuses it if the package is not the one asked for.

Input `keep_licence` (default `1`) says whether the shim keeps the licence and holds the clock (below). With `0` the
build only traces, and it is **passive**: nothing of the engine's code is touched where it is not watched — no relays
of its direct calls to the kernel unless the file `raw-syscalls` asks for them, no stubs at the helpers, no stand-in,
no replacement of the game's `tick` (those places are Delta's; in another engine they would be so many wrong
addresses) — and the engine is written out at the load as well (`engine-<tag>-load.dmp`), before anything can end
the process. `test/trace.sh <work dir> <exports.txt> [tag]` tries that build on a desktop for any export list.

Input `engine` names another engine packed the way Delta's is (its library too `libzstd-jni-1.5.7-6.so`): a
directory of `engines/` with its `exports.txt`. The shim then forwards that engine's exports (`gen_forwarders.py`
makes its forwarders on the runner) and writes it out; it must be built with `keep_licence=0`, since the licence
side knows only Delta's places. First use: Kawaii 2.0.0 (`engines/kawaii-2.0.0`, 380 exports); its patch 2.0.1
exports the same 380 names (`engines/kawaii-2.0.1` holds the same list: the engine is another binary, 60,536,400
bytes, whose natives lie 16 bytes further on). Each build's folder
of the trace is its own, named after its tag (`<tag>-trace` in `KawaiiDebug`; Delta's is `delta-trace`, as before).

Input `bundle`
may hold `standin-records` too (what the stand-in kept on another phone: see "The stand-in for the key service").

`build.sh <ndk> <output .so> [tag]` builds the shim alone and refuses it unless it exports exactly `exports.txt`
(`DELTA_KEEP_LICENCE=0` in its environment: without the licence). It needs `DELTA_CERTS_H`, the header `certs.py`
makes of the build's stand-in (its root and the certificate it answers with: a private key, made in the work directory
and kept nowhere), and builds BearSSL with `bearssl.sh` (the tarball of 0.6 from bearssl.org, refused unless its sha256
is the one pinned there; MIT; hidden symbols, so that the shim exports nothing of it).
To regenerate `forwarders.S` and `names.h` (a new Delta with other exports): put the names in `exports.txt`
(`readelf --dyn-syms -W lib.so | awk 'NR>3 && $7 != "UND" && $8 != "" {sub(/@.*/, "", $8); print $8}' | sort -u`),
then `gen_forwarders.py`.

`test/run.sh` tries the shim on a desktop (arm64: the forwarders are arm64 code): built for the host with stand-ins for
Android's headers, against a fake engine with the same exports, with the stand-in in it (the fake engine with a bundle
of roots, a TLS hello of its own through the engine's table, an echo server behind `standin-addresses`, and Python's
TLS trusting the root found in the engine's bundle). The stand-in's own test runs first (`test/standin_test.py` with
`test/standin_server.c`: Python's TLS as the engine and as the real service; it needs the `cryptography` package).

## The licence that does not run out

A key (free, for 24 hours) is entered once. The engine asks Delta's key service whether it is good and writes the
licence as two files in `/sdcard/Delta/Internals/Cache/`: `.license` and `license`. From then on the check is on the
phone: at every start the engine reads its clock and the two files before it calls any server, and with its clock two
days ahead it showed the key screen after that one look (the licence files were gone, no server had been asked). The
licence is bound to the application's identity: a build signed with another key is another device to it, and it drops a
licence that is not its own.

So the shim does two things, and nothing in the engine is touched:

- **the hold**: the engine's wall clock never goes past `hold-hours` (4) after the moment its licence was first seen.
  The places in the engine that read the clock for its network stack keep the real time (a certificate is checked
  against it): they are named in `REAL_TIME_CALLERS` as `E+0x...` in this build of the engine (every build is
  obfuscated afresh: in another they are others, and the "clock:" lines of a trace name them); the log marks them
  `(given the real time)`, and a held read `(held)`.
- **the licence, kept safe**: a copy of both files is kept in `delta-trace/licence/`, with the moment it was first seen.
  Before the engine starts, the files are made the copy's again: put back when they are gone, put back over another
  build's when what lies there is not the copy's (those are kept in `licence/not-ours/`). While the engine runs the
  copy follows the files: a new key gives a new licence, and a new moment for the hold.

What this gives: one key, entered once on a phone, the normal way; the build does not ask again. On another phone: the
same, with a key of that phone's own. It needs the access to all files (the copy lives on the shared storage). The key
service can be kept from the engine (`block-licensed`: by default the build does so once a licence has been seen), and
a start with it unreachable was tried: the engine signs in from its licence all the same.

The files in `/sdcard/KawaiiDebug/delta-trace/` are read again every second while the app runs, so that things can be
tried without a new build:

| file | what it does |
|---|---|
| `shift` | seconds (they may be negative) added to the engine's wall clock |
| `hold-hours` | how many hours after the licence was first seen the clock is not to go on; `0`: no hold |
| `real-time-callers` | places in the engine (`E+0x...`, one a line) that keep the real time; replaces those in the source |
| `block`, `block-licensed` | hosts the engine does not reach, a part of a name on each line: always, and once a licence has been seen (`platoboost`, `0e.nz`: the key service, unless the file says otherwise) |
| `no-restore` | while it exists, licence files that are gone are not put back |
| `no-raw` | while it exists at the app's start, the engine's own calls to the kernel (`svc #0` in its code) are *not* relayed by the shim (they are unless it does; `raw-syscalls` of the first builds forces it) |
| `census` | libraries (a part of the file's name on each line) whose reads of the wall clock are counted place by place; every ten seconds the log says which read how often (`census:` lines). Nothing is changed for them. `libroblox` unless the file says otherwise |
| `held-callers` | places of those libraries (`libroblox.so+0x1234`: the name, `+`, the distance from the library's start in hex) that are given the engine's clock, held as the engine's is. Unless the file says otherwise: `os.date` and `os.time` of the game's script language (`DEFAULT_HELD_CALLERS`, for this build of the game's library: in another build the census names the places again) |
| `no-tick` | while it exists, the game's `tick` is left alone |
| `tick-shift` | hours (negative allowed, fractions allowed): how far the game's `tick` is moved for the scripts. The time left in the window is counted from the tick, so it shows another number: with the count at 14 h 56 m and `-985` in the file, 999 h 56 m (41 days, which the window shows as `1mo 11d`: it changes to months after 30 days). The top of its format, a thousand years less a month: `-8759841.07` |
| `helper-hooks` | the engine's functions for the licence that say who asks them (`helper:` lines: the place the call came from, and the frames above it): a distance from the engine's start in hex, a name, on each line. The eight of this build unless the file says otherwise |
| `no-helper-hooks` | while it exists, they are left alone |
| `device-id` | sixteen hexadecimal characters: the id the engine is given when it asks Java for the device's (`Settings.Secure.getString`), in place of the phone's own. Never written down. The tables are put in the engine's way from the first start then, whatever `jni-watch` says |
| `device-profile` | other facts of the phone the engine is given in place of the phone's own, a name and a value on each line: `sdk N`, `width N`, `height N`, `dpi N`, `serial TEXT` (`serial` alone: empty). What the engine reads of them is written down as numbers |
| `helper-hooks-failed` | the same valve for the stubs at the engine's helpers: a start leaves them off while it is there |
| `jni-watch` | while it exists at the app's start, the engine is given the shim's tables in place of Java's, and what it asks of Java is written down (`jni:` lines: the classes, methods and fields by name; strings by length, never what they say; a web address by its host). It may hold a number: the start of this build from which that begins (an empty file: at once) |
| `jni-classes` | a part of a class's name on each line: the natives of those classes, and only those, are wrapped (`gloop`, the engine's loader class, unless the file says otherwise) |
| `jni-starts` | the shim's count of the starts of this build (for the number in `jni-watch`) |
| `jni-watch-failed` | made when the watching begins and taken away once the run has stood a minute: while it is there a start leaves the watching off, so that a run that died with it on is not followed by another |
| `tick-place` | the game's `tick` in another build of its library: the name, `+`, the function's distance from the library's start, the helper's, the pusher's, the first word, in hex |
| `licence/` | the copy, `seen-at`, `previous/` (the licence before this one), `not-ours/` |
| `standin-records` | what the stand-in keeps of the key service's answers: for each kind of request (a name, a method, a path) the whole answer — never anything of the request (the query of the expiry request carries the key). It is the phone's and the build's alone. Deleted, the next request of each kind is asked of the real service again and kept anew |
| `standin-off` | while it exists, the stand-in leads nothing: the engine talks to the key service itself |
| `standin-ask` | while it exists, nothing is answered from the recordings: the real service is asked every time (answers are still kept) |
| `standin-addresses` | addresses (`a.b.c.d`, `a.b.c.d/bits`, or IPv6; one on each line) whose connections of the engine's are led to the stand-in as well as Cloudflare's ranges and the refused names' addresses |

A build with `keep_licence=0` keeps no licence, and for it there is no hold.

**Where the engine's window gets its clock.** With all of the above the engine's own check is held, but the clock and
the time left shown in the corner of its window kept the real time: they are not computed from a read of the engine's
(through the library, by `syscall()`, by name through `dlsym`, nor through its own `svc #0` stubs, all watched now).
The window is drawn by scripts of the game's language. Its clock is `os.date` (it reads `time()` once a second): a
place of the game's own library, `libroblox.so`, which `held-callers` gives the held clock. Its time left is the key's
end less `tick()`, and `tick()` reads no clock that a hook sees: the game computes it from the counter the processor
keeps from the phone's start (`cntvct_el0`) and one starting value taken at the first use (so that a changed clock on
the phone does not move it), which is why every hold left it real. Every ten seconds the log says how often the
scripts asked the tick (`tick: the scripts asked the game's tick N time(s) in 10 s`). The game's `tick` (found
by its name in the game's own tables: `named-tables.yml` on the runner reads them) is therefore exchanged for a
replacement of the shim's: it asks the game's helper for the real tick and, once the hold is engaged, answers with the
held time plus the part of the time since that is less than half a minute. The count in the window stands still, and
scripts that measure short times with `tick()` still can; twice a minute the tick goes back by up to half a minute.

**What the engine asks of Java (`jni-watch`).** The licence's identity changes with the app's signature, and the
engine reads no property and no file of the phone through anything watched: whatever it holds of the phone it gets
from Java, which calls its natives and hands them an `Activity`. To see what it asks — for the identity, and for the
time — the engine can be given the shim's tables in place of Android's: copies of the JNI specification's table
(`jni_table.h`) in which every place goes through the shim; the places that name a class, a method or a field, make
or read a string, or call a method write the call down (names; lengths of strings, never what they say), and all do
what was asked with the thread's real table. The natives the engine registers are wrapped by a small relay (one
instruction of the engine's code is not touched: the relay sits between Java's call and the native) so that the
engine is handed the shim's table. Only the natives of the classes named in `jni-classes` are wrapped. It is off
unless `jni-watch` is there, a run that dies with it on is not followed by another that has it (`jni-watch-failed`),
and a number in `jni-watch` says from which start of the build on. On the phone it has stood two starts. There the
engine asked Java for a setting of `Settings.Secure` by a name of 10 characters and read a string of 16 (the shape of
the device's id, `android_id`), then for the package's name and version, its data directory, the external storage's
directory and the screen's size. Every `jni:` line says from where it was asked: `E+0x...` is the engine, a library's
name is the game's own code (it asks Java through the shim's tables as well when the engine hands it their pointer).
Which of it the licence is bound to is not known.

**A licence that belongs to no phone (`device-id`).** Android gives a device id differently to each signature, user
and device, and a licence made under one id does not work under another. With sixteen hexadecimal characters in
`device-id`, Java's answer to the engine is that fixed id instead of the phone's own. A key entered then is bound to
the fixed id: its two licence files work on every phone that runs the build with the same id, and the hold keeps
them from running out. Nothing of a real device leaves the phone. The moment the licence files change, the copy is
made again and the hold is counted from that moment (`licence/previous/` keeps the one before).

On the phone (19 Dec) this was confirmed: with a fixed id the check read the first licence file and stopped — no
second file, no time — and both files were removed; and every question about the device that the log shows is asked
by the engine itself (`E+0x...`): the id, a property by a name of 11 characters (the serial number's: empty), the
Android level, the screen's size and density, the package's name and version, the directories. What can differ
between phones is the Android level and the screen; `device-profile` fixes them too. The reads of the engine are
written down as numbers (`jni: the engine reads Build$VERSION.SDK_INT: ...`), which is how a phone's own values are
taken for its profile.

**A build that sets itself up (the bundle).** Nothing has to be copied to the other phone by hand. A build can bring
the licence and the settings that go with it, compiled into the shim: `bundle.py` turns a directory —
`licence/.license`, `licence/license`, `licence/seen-at`, `device-id`, `device-profile`, `hold-hours`, `tick-shift`,
as they lie in the trace folder of the phone the key was entered on — into a header (`BUNDLE_...`), and `build.sh`
compiles the shim with it (`DELTA_BUNDLE_H`; the workflow's input `bundle` names the directory packed and sealed on
the release, opened on the runner into `work/bundle.h`, which is kept nowhere). The bundle holds a key: it is never
committed and never printed; the workflow says its shape only. The files of the trace folder stand above the bundle
where they exist. Such a build on a phone where the app has just been installed: install it, start it, allow the
access to all files it asks for (the app's own requirement: its files lie in the shared storage) — and the licence
is in place before the engine first looks for it. For the shim makes the copy from the bundle as soon as the storage
can be written, puts the two files into Delta's folder before the engine starts, and again, at once, whenever the
engine asks the library whether the files are there and they are not; the fixed id and the fixed facts are the
build's from the first start on, so the engine is given the shim's tables from the first start too.

**The engine must reach its key service at every start; whether the licence is good it decides itself.** The files
`block` and `block-licensed` refuse the names of the key service at the library (`getaddrinfo`). That does not keep
the engine from it: on the phone (19 Dec) it asked a public DNS resolver for each refused name over a direct
connection (`connect(8.8.8.8:443)`, the query), and connected to the name's address — in every start, with the
licence accepted all the same. When the way was closed completely (the resolver and the addresses refused;
22:57 that day, a fresh install), the engine read its licence files, asked the service, got nothing, and at once
decided the licence was invalid and tried to remove it. So the service's answer, or at least the exchange with it,
is part of every start. What is asked is not known. That the decision whether the licence is good is the engine's
own — its files and its clock — is shown by the two starts after the first key's real end (15:18 and 17:23 that
day): the service was reached as ever, and the licence, really ended, was accepted; both licence files were written
again after the exchange, byte for byte as before.

So the way to the service stays open: its name is refused at the library, as the files say, and the engine's own way
around that is left to it. The block by address exists, for when it is asked for (`block-addresses`: the refused
names' addresses, looked up by the shim itself; and the engine's connections to public DNS resolvers) — and must
not be the default, for the reason above.

**The stand-in for the key service.** The engine needs its exchange with the service at every start, so it is given
one: with a server of the shim's own. The engine's connections to the service's addresses are led to the stand-in, a
small TLS server on the loopback (`standin.c`; BearSSL 0.6 compiled into the shim). The first request of each kind
(a name, a method and a path — never mind the query) is passed on to the real service — over TLS, verified with the
engine's own roots — and the answer is kept whole; every later request of that kind is answered from the recording.
The real service is asked once, and never again: whatever it would then say about a key's end is not heard, and the
decision stays the engine's own, with its clock held.

On the phone (20 Dec, 03:39 the user's time; a fresh install): the engine asked `GET /public/connectivity` of the
service's four names and `GET /public/expires/6?identifier=…&key=…` of `api.platoboost.me` — five requests, each
passed on once and kept (status 200), the sixth answered from the recording. At the next start (03:45) all four
requests were answered from the recordings, and the real service was not asked. The engine (curl 8.21.0, OpenSSL
3.5.8) trusted the stand-in: the exchange of the root stood. Its other connections, to `gloop-cdn.pages.dev` and
`gtelem.net` (also behind Cloudflare), were passed on untouched.

For the engine to trust the stand-in, one of the 113 roots in its own bundle of roots (curl's `cacert`, plain in the
engine's memory from the moment it is loaded: `E+0x1208c33`, 189 KB) is made the stand-in's root before the engine's
`JNI_OnLoad` runs. A root's place in the bundle is its name's line, a line of `=`, a line of fingerprint and its text;
the place is rewritten with the same number of bytes — two comment lines, lines of `#`, and the stand-in's root where
the old one was — so nothing moves and nothing else in the engine is touched. The root taken is one of no use to
anything the engine may legitimately reach (the issuers behind Cloudflare, and Roblox's and Google's own, are never
taken); the log says which. The bundle is looked at again after the engine's start and every two seconds.

The stand-in reads the server's name out of the engine's hello (the first bytes of a TLS connection are in the clear)
and answers only for the names its certificate is for: the key service's (`certs.py`: the four names the engine was
seen asking for, and their domains). Any other led connection is passed on to where it was going, byte for byte, so
nothing else the engine does is disturbed. Led are the engine's connections to port 443 of Cloudflare's ranges (behind
which the service lies: its names answer with addresses of 104.21, 104.24 and 172.67), to the addresses of the names it
was refused on port 443, and to those of the file `standin-addresses`. Not led: its connections to public DNS
resolvers; the game's connections, which do not go through the engine's table.

What is written down (`stand-in:` lines): every connection taken (the name it asked for, where it was going, whether
the stand-in answered or passed it on), and every exchange — the method, the path without its query, the host, the
number of headers and the length of the body; whether it was answered from the recording, passed on and kept, or the
real service could not be asked; the status and the length of the answer. Never a query, a header's value, or a
body. The recordings (`standin-records` in the trace folder) hold the name, the method, the path without its query,
and the whole answer — nothing of the request, so nothing of the key (the query of the expiry request carries it):
they are the phone's and the build's alone all the same. An answer is kept only while the licence is in place, and
only a success. A build may bring recordings (`standin-records` in its bundle, `bundle.py`): a phone where it is
installed fresh answers from them, and never asks. A recording brought by a build, or kept by a build before this
one, is for any name: it answers the same path asked of any of the service's names.

Seen on the phone: the answer given again was accepted (two starts). What the expiry answer is bound to — the key's
end as the service saw it then — does not matter: the engine's clock is held, so the same end is always ahead.

**The licence is kept.** The engine takes its licence files away through the library's `unlink` (seen at a failed
check: `exists`, `remove_file`, `unlink`, for each file). While a copy is kept, a request of the engine to `unlink`,
`remove` or `rename` one of the two files is answered as done and not carried out: the app's "remove key", and the
removal after a check that failed, change nothing that a start does not undo. The copy itself is not replaced by
what is not a licence's shape (a file emptied or cut): the next start makes the files the copy's again.

**The window's clock is the phone's.** The clock in the corner of the window is read through `os.date` or `os.time`,
the time left is counted from `tick()` (it ran down while those were held and the tick was not, and it stood still
once the tick was). No place of the game's library is held by default now: the clock shows the phone's time, while
the engine's clock and the tick are held and the count stands still. `tick-shift` moves the tick the scripts get, so
that the count shows a number of the user's choosing.

**Who asks the engine's licence helpers (`helper-hooks`).** The engine's calls to its own functions are indirect —
each target is worked out at the moment of the call — so the function that decides whether a licence is good cannot be
found by following branches in the plain dumps. But a start goes through six small helpers for the licence, each
beginning with the allocation of its stack frame (an instruction that can stand anywhere): `exists`, `read_file`,
`time_now`, `remove_file`, `write_file` and one more clock, found by watching the engine's calls to the library. The
shim exchanges that first word for a jump to a stub of its own that writes down the place the call came from and
the chain of frames above it, then does the word and goes on. So one start of the build draws the map of the licence
check — the functions to read in Ghidra (`ghidra.yml`) — for the patch that would make the check say yes, which is
what a build like Kawaii's must have done. On the phone the eight calls of one start fell into two functions of the
engine: one asks `exists`, `read_file`, `exists`, `read_file`, `time_now` (the check), and one, nine seconds
later, `the_other_clock`, `write_file`, `write_file` (it writes both licence files again at every start). Both are
watched too from then on (a function that begins with a call can be as well: the stub makes the call again from
itself), so that the next start says who asks the check — and so on up, one start at a time, until the place that
decides is reached. During the check the engine reads nothing else of the phone: the two files and the time. The engine's indirect calls can also be read from a plain dump: each target is the address of a word in a
table plus that word plus a constant.

**Where the jumps go.** The relays of the engine's own calls to the kernel, the stubs at its helpers and the
replacement of the game's `tick` each begin with one instruction exchanged for a jump: a jump of the processor
reaches 128 MB, so each needs a page of its own within reach. The first build asked the kernel for such a page at
two fixed distances from the engine, by addresses that were not whole pages; this kernel (6.6) refuses
`MAP_FIXED_NOREPLACE` at such an address, the refusal was taken for a kernel without the flag, and what was left was
one try on each side: the relays came on one start and not on another, and the stubs and the `tick` never. Now the
map of the memory (`/proc/self/maps`) is read, and the page is the free one next to the range: the first above it,
else the last below it, always a whole page, and always within reach of both ends of the range. When the memory is
taken all round, a page is borrowed from what the linker reserves between the parts of a library and never uses (a
page without rights between two mapped parts of one file), nearest first. Such a page belongs to a file, and a file's
page is refused execution once it has been writable: it is made executable first, then written, then executable only.
Each page found is a `map:` line in the log, and when there is none the line says what the map held in reach. A
borrowed page is put back as it was if it is not used.

**A phone where nobody writes the files.** A file that is not there leaves the build its defaults: once a licence has
been seen the key service's names are refused at the library, and the engine's connections to the service are led to
the stand-in, which keeps the answers and gives them again; the engine's own calls to the kernel are relayed, the clock of the game's
script language is held, and the game's `tick` answers with the held time. So on another phone: install, give the access to all files, enter one key once; the
copy of the licence is made when the key is accepted, and the hold is counted from that moment — and the stand-in has
asked the service for that key's answer once and keeps it.

## On the phone

The user installs the build beside their own and starts the app; the engine is loaded at once (the app's splash
activity starts it before anything else). No sign-in and no game are needed for the dump. The app asks at its start for
the access to all files: it has to be given (the page opens by itself), or the dumps stay in a directory nothing else
can read. The files are in the first of these directories the app can write:

- `/sdcard/KawaiiDebug/delta-dump/` (the usual one),
- `/sdcard/Delta/Internals/Cache/delta-dump/`,
- the app's own directories (always writable, but a reader on the phone may not reach them).

`engine-<tag>-t0.dmp`, `engine-<tag>-t1.dmp`, `engine-<tag>-t30.dmp` (`-late-` if the first writable moment came
late), `maps-<tag>-<t>.txt`, `<tag>-log.txt`. The log also goes to logcat under the tag `DeltaDump`. The files of the
trace (above) are in `/sdcard/KawaiiDebug/delta-trace/`.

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

`lookdump.py` looks into dumps without writing files, for the first look at a new engine: `INFO DUMP...` (per segment
whether it is plain code now: the share of the instruction words that decode), `AT DUMP OFFSET[:COUNT[:NAME]]...`
(the first instructions at engine-relative offsets: are the natives plain?), `FIND DUMP WORD...` (where a sequence of
instruction words stands: the engine's `openat` wrapper), `DIFF DUMP_A DUMP_B` (what changed between two dumps).

`undump.py DUMP OUT.so [ENGINE.so]` writes a dump back as a library file (the segments keep their file offsets, so
the ELF header stays valid: Ghidra, readelf and objdump read it) and says how much of the code differs from the file.

# Reading a run of the script executions on the phone (25 Dec 2026, `HANDOFF.md` 19zz, 19zza, 19zzb)

The working copies of these are `/tmp/opencode/cap201/b80x/` (build 80's test) and `/tmp/opencode/cap201/b81x/` (build 81 on); these
are the same files, kept here against a wipe. They read the phone's own logs, which this box sees at `/sdcard/KawaiiDebug/`:
`nokey.log` (Java: `<epoch ms> [<thread>] <text>`) and `minihook.log` (the hook: `minihook: [<HH:MM:SS.mmm UTC>] <text>`; with the flag
`ui-trace` every call of the engine into Java, by the shapes of its arguments). They print ids and long tokens masked.

- `winlog.py LOG SINCE UNTIL [SKIPREGEX] [MAX] [WIDTH]` -- the lines of one log in a window of 2026-12-25 (HH:MM:SS[.mmm] or MM:SS).
- `b80-tl.py SINCE UNTIL [short]` -- the two logs merged by time: the editor's requests, the `exec:` lines, the engine's callbacks, the
  UI events of types 8 and 12. `b81-tl.py NAME [--pad-lo S] [--pad-hi S]` -- the same for a run of presses, read from its taps.
- `mt.py LO HI` -- the engine's main thread's syscalls AT THE TIME OF EACH (the hook's notif lines carry it), with the requests, the
  queue's start and return, the engine's reports: who moved first after a queue.
- `mtstat.py` -- build 80's test counted: per accepted queue, the main thread's clock calls before the marks were put back, against
  what became of the press (ran / refused / nothing). Reads copies of the two logs in `/tmp/opencode/cap201/b80x/logs/`.
- `b80-findtext.py TREE WORD...` -- `dexdec.py --find` over a smali tree with every failure swallowed (dexdec.py stops at the first
  malformed register reference): the vendor's decoded literals that contain a word.
- `drive.py [--skip-launch] [--fast N --fast-gap S] [--slow N --slow-gap S] [--spam N] [--name NAME]` -- Kawaii from a cold start into a
  game on the agent's display (`input -d <display>`, `screencap -d <SurfaceFlinger id>` into a file), the editor's Execute tapped as
  asked; the taps' times in `taps-NAME.txt`. `taps.py NAME X Y OFFSET...` -- taps at given offsets. `summ.py NAME [--from --to]` -- what
  became of each press, and the count; `summ.py req:NAME --from HH:MM:SS --to HH:MM:SS` needs no taps: the presses are the editor's
  execute requests the JNI trace shows in the window (the way to read presses made with the AndCode Android tools, 19zzb).
  From 25 Dec 07:20 UTC the phone is driven with those tools (`android_ui_action` taps on the agent's display, `android_adb_screenshot`),
  not with adb from the shell: drive.py and taps.py are the adb way, kept for a phone where they are asked for.

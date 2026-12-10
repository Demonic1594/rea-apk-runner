Output of the workflow `engine-emu`, runs 48403805054 and 48443174320 (Dec 9, 2026, 21:15 UTC), on the release inputs
`kawaii-emu-inputs.tar.gz` (102,599,329 bytes) and `base.apk`:

- `captures-summary.txt` - `vmtrace.py summary` of the three access lists captured on the device (ctx-A, ctx-E, ctx-F)
- `experiments.log` - one line per replay of the install path (35 runs: 34 with the capability changed, and
  `authproc` = the authorised process's own saved state, pid 15328)
- `summary.md` / `summary.json` - the table: blocks, fetches, outcome, and where each run stops matching `base` and `auth`

Not in git (size): the access lists, the register traces and the lifted listings (`base.lift.txt`,
`auth.lift.txt`, `authproc.lift.txt`) - they are the artifact `kawaii-vm-traces` of that run and the
release `kawaii-vm` (`kawaii-vm-traces.zip`).

Run 48433121778 (Dec 9, 21:50 UTC) added the taint tables (`base.dispatch.txt`, `auth.dispatch.txt`,
`authproc.dispatch.txt` here; the tables themselves `*.taint` in the artifact and the release): for every
fetched field, the registers that still hold something of it one, two and three fetches later, and the
branches and indirect jumps it decided.

Run 48443174320 (Dec 10, 01:20 UTC) added the decoded fields: `keys-summary.txt` (what the 4,216 + 5,530
decoded fields look like) and `base.instructions-summary.txt` (the fields grouped into instructions).
The listings themselves (`base.keys`, `auth.keys`, `authproc.keys`, `base.instructions.txt`,
`auth.instructions.txt`) are in the artifact `kawaii-vm-traces` and the release `kawaii-vm`.

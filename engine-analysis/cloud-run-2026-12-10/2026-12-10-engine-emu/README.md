Output of the workflow `engine-emu`, run 48403805054 (Dec 9, 2026, 21:15 UTC), on the release inputs
`kawaii-emu-inputs.tar.gz` (102,599,329 bytes) and `base.apk`:

- `captures-summary.txt` - `vmtrace.py summary` of the three access lists captured on the device (ctx-A, ctx-E, ctx-F)
- `experiments.log` - one line per replay of the install path (35 runs: 34 with the capability changed, and
  `authproc` = the authorised process's own saved state, pid 15328)
- `summary.md` / `summary.json` - the table: blocks, fetches, outcome, and where each run stops matching `base` and `auth`

Not in git (size): the access lists, the register traces and the lifted listings (`base.lift.txt`,
`auth.lift.txt`, `authproc.lift.txt`) - they are the artifact `kawaii-vm-traces` of that run and the
release `kawaii-vm` (`kawaii-vm-traces.zip`).

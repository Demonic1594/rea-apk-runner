# The stubs of the vendor's 1.9.4, as the one tap found them

What the workflow `stub-pipeline.yml` published as `stubs-1.9.4` in its last merge run (49440808302, 15 Dec 2026),
unabridged:

- `report.md`, `report.log`: the table (29 sites, 36 branches) with what every stub is for, and which chains converged;
- `minihook-lines.c`: the rows of the hook's `STUB_PATCHES`, as spliced into `engine-analysis/capture/minihook.c`
  (with `splice_stubs.py` of the build inputs);
- `stubgen-lines.py`: the same rows for the emulator's generator (`patchkit-stubgen.py`);
- `stubs.json`, `stubs.spec`: the chains' stubs as the pipeline keeps them, and the checks a site has to pass.

Every chain of the permit (six lines), of the lease's signature and of the expiry of the capability converged, and
the genuine run of the four natives was verified with the merged table. The two chains of the age checks inside a
script's natives (`time-begin`, `time-queue`) stopped on loops, as on 1.9.3: the application keeps the lease fresh
instead (NoKey: a new lease before a script when the last one is 40 s old).

To find the table again for another vendor build: `engine-analysis/README.md`, and section 9 of
`engine-analysis/REPORT-vm-of-the-engine.md`.

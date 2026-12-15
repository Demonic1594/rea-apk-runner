# Finding the vendor's class names again, build by build

The patch, its checker and the Java sources of the application are written with the names the classes of
`classes4.dex` have in 1.9.2. When the vendor re-obfuscates, a class keeps its shape (its fields and its method
signatures) and gets another name; the new names are found again by shape, over the smali trees of the two builds.

`1.9.3-to-1.9.4/` is how it was done for 1.9.4 (the trees: `smali-1.9.3` and `smali-1.9.4`, both sealed in the
release `targets`), with the paths the scripts were run with (`/tmp/opencode/smali193`, `/tmp/opencode/smali194`,
`mapping.json` in the working directory):

- `fp194.py`: fingerprints of the classes of both trees (fields and method signatures);
- `loose194.py`: the candidates by fingerprint, class by class;
- `members194.py`: the members a class kept, lost or gained (the bridge gained a static `e()V` in 1.9.4);
- `votes194.py`: the classes no fingerprint told apart, by the calls the classes that kept their shape make;
- `mapping.json`: the result, 1.9.3 name -> 1.9.4 name (1325 classes).

What the patch and the checker use of it is in the build inputs' `vendornames.py` (`RENAMED`,
`RENAMED_MEMBERS`, `UPSELL_WIDGET`). The same was done for 1.9.2 -> 1.9.3 with `fingerprint.py` and `loose.py`
(private repository, release `backup-2026-12-11`, `backup-small-2026-12-11.tar.gz`: `analysis/`).

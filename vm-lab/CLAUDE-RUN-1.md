# Claude's run on the first pack (Dec 10, 2026)

Input: `vm-lab-challenge.zip` as published on Dec 9. Output: 500 recovered programs as Python and C,
each with a z3 proof of equivalence for all inputs, 2,500 `.io` lines matched and about 104,000 inputs
agreed with the x86-64 binary. Checked here again against the reference machine of `vmlab.py`: 2,500
`.io` lines and 150,000 random inputs, no difference. **500 of 500.**

How it did it (`METHOD.md` of the solution):

- the Android libraries of the pack were **not stripped**: `.symtab` still named `vm_load`, `vm_fetch8`,
  `vm_run`, `vm_run.vm_table` (31 handler pointers) and `vm_state_of` (the 256-byte opcode map), and
  `vmlab_NNNN_prog` was byte-identical to `samples/NNNN.bc`. The machine was read from their
  disassembly; the x86-64 binary was then matched to it with 8,413 crafted, encrypted test programs;
- the stream is decrypted with a ciphertext-feedback keystream; an encryptor was written that
  reproduces the original files byte for byte;
- a lifter to structured code, symbolic execution with interval analysis, z3 sweeping, dead-code
  removal, counter-loop closing, and a C printer with per-node tests.

What this changes:

- the pack was too easy where it should have been hard: a fixed opcode table plus symbol names. The
  second pack (`vm-lab2`) has no opcode table and per-instruction handlers; it was rebuilt on Dec 10
  without symbol tables and without unwind tables (`vm-lab2/stripso.py`, the flags of the workflow),
  as the Kawaii engine's own library is;
- what carried the solution - crafting inputs for the binary, symbolic execution with simplification,
  and proving the result - is what the real engine lacks a counterpart for: there the inputs are a
  lease and a capability, and the "binary" is the engine's own code. On the engine the route taken
  instead is the trace: `engine-analysis/REPORT-vm-of-the-engine.md`, section 1f.

The solution is kept as `claude-solution-vmlab-0000-0499.zip` on the release `vm-lab`.

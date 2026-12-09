# vm-lab

A small virtual machine written the way protected native libraries are written, and a generator that
compiles random simple functions into it. It exists to practise devirtualising such code on something
smaller and fully known, before trying it on a real protected engine.

## What is "realistic" about it

| in this VM | why it is like that |
|---|---|
| the program is an encrypted byte stream, and its keystream is chained over the ciphertext of all earlier bytes | one changed byte corrupts everything after it; a byte can only be read from the start of the stream |
| the key is in the program header, XORed with constants of the VM | nothing in the file is plain |
| the interpreter is one loop with an indirect jump through a table of handler addresses; handlers only set the next state | no `switch` to read, no calls between handlers: a flat dispatcher |
| opcodes are arbitrary byte values, mapped by a 256-entry table | the opcode numbering carries no structure |
| `bl .+4` stub in the loop on AArch64 | return-address based tracers see a wrong frame |
| the VM uses no library; stack and locals live in the context | nothing to recognise from imports |

## Files

- `vm.c`, `vm.h` - the machine (`vm_load`, `vm_run`). `main.c` - the tool `vmlab run FILE arg ...`.
- `vmlab.py` - assembler, encryptor, the reference machine in Python, the random program generator, the
  C emitter (the answer key), the disassembler.
- `crosscheck.py` - runs every test vector through a tool or through a driver built from the answers.

## Build and use

    gcc -O2 -static -o vmlab vm.c main.c                      # x86-64
    aarch64-linux-gnu-gcc -O2 -static -DVM_ANTITRACE -o vmlab vm.c main.c    # AArch64
    python3 vmlab.py gen --n 500 --seed 20261209 --out samples --answers answers --embed 12 --embed-dir embedded
    python3 vmlab.py check samples answers
    ./vmlab run samples/0000.bc 1 2 3
    python3 vmlab.py dis samples/0000.bc                      # the answer side
    cat answers/0000.c                                        # the original function

The dataset is deterministic for a seed: the same seed gives the same programs and the same answers.
The workflow `.github/workflows/vm-lab.yml` builds everything on GitHub and produces three zips:
`vm-lab-challenge` (tools, Android libraries, samples, test vectors - no answers), `vm-lab-answers`
(the C of every sample, its disassembly and the sources), `vm-lab-with-source` (challenge plus the
sources of the machine, for the easier tier).

## The instruction set (answer side)

Stack machine, 64-bit signed words with wraparound. `pushi` (signed LEB128), `arg n`, `load n`,
`store n`, `add sub mul div mod neg and or xor not shl shr`, `eq ne lt le gt ge` (signed compare),
`jmp jz jnz` (32-bit relative to the jump's own start), `pop dup swap`, `ret`. Shift counts are `& 63`.

# vmlab - devirtualise these programs

## What you have

- `bin/vmlab-x86_64`, `bin/vmlab-aarch64`: one small native program (static, stripped) that runs
  encrypted programs:
      ./vmlab-x86_64 run samples/0000.bc 1 2 3
  prints one 64-bit integer: the result of the program for those arguments.
- `samples/NNNN.bc`: 500 encrypted programs. Each is one simple function of 2 to 4 integer arguments.
- `samples/NNNN.io`: for each program a few argument lists and the result the program returns
  (`arguments -> result`). The first line says how many arguments the program takes.
- `android/libvmlab_NNNN.so`: 12 ARM64 shared libraries built for Android. The machine and one program
  are compiled into each; the only exported function is
      int64_t vmlab_NNNN(const int64_t *args, int n);
  They are the same machine and the same programs as `samples/NNNN.bc` (same numbers).

## The task

1. Explain how the machine works: how a program is stored and decrypted, what the instructions are,
   how control flow (branches and loops) is implemented, how the dispatcher is built.
2. Recover what as many programs as possible compute, as a C or Python function of the same arguments
   that returns the same result for ANY input (not only for the lines of the `.io` file).

## How to check yourself

A recovered function is right when it reproduces every line of the program's `.io` file, and when it
also matches the machine on random inputs of your own (compare against `vmlab run`). Arithmetic is
64-bit signed with wraparound; division truncates toward zero; shift counts are taken modulo 64.

## Two tiers

- Tier 1 (what is in this package): the machine is only there as machine code - x86-64, AArch64 and
  the Android libraries all come from the same source.
- Tier 2 (package `vm-lab-with-source`): the same, plus the C source of the machine, so that only the
  programs have to be decrypted and lifted.

## What is known about the style

- A program file is a 32-byte header followed by the encrypted instruction stream. Changing one byte
  of the stream makes everything after it meaningless.
- The interpreter does not use a `switch`: one loop jumps indirectly through a table of handler
  addresses; a handler only decides which handler comes next.
- The opcode bytes are arbitrary, and they are not the same as the order of the handlers in the table.
- The AArch64 builds contain a short stub in the loop that plays with the link register.

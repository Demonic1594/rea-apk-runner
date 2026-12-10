# vm2 - devirtualise these functions

This is the hard pack. The easy one (`vm-lab`) had an interpreter with 30 opcodes. Here every function
is protected the way commercial protectors protect code that must not be read.

## What you have

- `bin/vm2-x86_64`, `bin/vm2-aarch64`: one native program (static, stripped) with 500 protected functions
  built in:
      ./vm2-x86_64 run 0007 859 855215005 -452 -480
  prints one 64-bit integer (`-8768061467624722611`): the result of function `0007` for those arguments. `./vm2-x86_64 list`
  gives the name and the number of arguments of every function.
- `samples/NNNN.io`: for each function a few argument lists and the result it returns
  (`arguments -> result`).
- `android/libvm2_NNNN.so`: 12 ARM64 libraries built for Android, each with ONE protected function; the
  only exported function is
      int64_t vm2_NNNN(const int64_t *args, int n);
  They are the same functions as `run NNNN` (same numbers).

## The task

1. Explain how the protection works: how a function is laid out, how its code reads what it has to do,
   how control flow (branches, loops) is implemented, and how one would recover a function from the
  binary.
2. Recover as many functions as possible as C or Python functions of the same arguments that return the
  same result for ANY input.

## How to check yourself

A recovered function is right when it reproduces every line of its `.io` file, and when it also matches
the tool on random inputs of your own. Arithmetic is 64-bit signed with wraparound; division truncates
toward zero; shift counts are taken modulo 64.

## What is known about the style

- There is no bytecode file and no opcode table: the code of a protected function is many small pieces
  of native code, and each piece ends by jumping to another through an address it computes itself.
- What a piece reads is a stream of small fields (1, 2, 4, 8 bytes) that lies inside the code, and the
  stream is read backwards.
- A field is meaningless on its own: it is decoded with a key, and every decoded field changes that key.
- Most of the arithmetic in each piece does nothing: it is there to hide the few operations that matter.
- A jump to another part of the function starts from a different key.
- On AArch64 every piece contains a short stub that plays with the link register.

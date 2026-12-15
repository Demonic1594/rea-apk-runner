# the stubs of 1.9.4

29 stub(s), 36 branch(es), from the chains that converged. The caves start at E+0x2459100.

- `permit-queue-1`: converged
- `permit-queue-2`: converged
- `permit-queue-3`: converged
- `permit-queue-4`: converged
- `permit-queue-5`: converged
- `permit-queue-6`: converged
- `sig-authorize`: converged
- `time-begin`: stopped at iteration 2: the same jump is come to a second time with the roles swapped (E+0x32282b4: 2d0a77c -> 2d0a5ae, the reverse of 2d0a5ae -> 2d0a77c): the test of a loop, whose accepted block returns to it; a stub there would also turn this passage
- `time-queue`: stopped at iteration 7: with the stub at E+0x24591a4 the run comes back to fetch 2508385, where it was before (the checks go round: one forced, the next is met again)
- `time-valid`: converged

| where | register | refused -> accepted | kind | what |
|---|---|---|---|---|
| `E+0x2463310` | x8 | `2ae7f81 -> 2ae8030` | offset | line 5 of the permit (nativeQueue): test 1 of the chain permit-queue-5 |
| `E+0x24ecb6c` | x14 | `29e1c5b -> 29e1b94` | offset | the signature of the lease (nativeAuthorize): test 1 of the chain sig-authorize |
| `E+0x25dc7c0` | x14 | `2bc7e8b -> 2bc7dc6`, `2de8e28 -> 2de8d5d` | offset | line 6 of the permit (nativeQueue): test 6 of the chain permit-queue-6; the signature of the lease (nativeAuthorize): test 2 of the chain sig-authorize |
| `E+0x2ecb494` | x9 | `30f903c -> 24a0c88` | offset | the signature of the lease (nativeAuthorize): test 3 of the chain sig-authorize |
| `E+0x2efd6a0` | x11 | `3003eff -> 3003fc2` | offset | line 2 of the permit (nativeQueue): test 8 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 1 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 5 of the chain permit-queue-6 |
| `E+0x2f66e20` | x3 | `289324c -> 2893325` | offset | the signature of the lease (nativeAuthorize): test 1 of the chain sig-authorize |
| `E+0x2fd282c` | x6 | `2d3349f -> 2d33554` | offset | line 6 of the permit (nativeQueue): test 1 of the chain permit-queue-6 |
| `E+0x2fe6734` | x14 | `28fb2c3 -> 28fb388` | offset | line 2 of the permit (nativeQueue): test 7 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 8 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 4 of the chain permit-queue-6 |
| `E+0x30de2bc` | x9 | `297c06f -> 297bfac` | offset | the signature of the lease (nativeAuthorize): test 2 of the chain sig-authorize |
| `E+0x3112664` | x19 | `2a1d573 -> 2a1d642` | offset | line 2 of the permit (nativeQueue): test 6 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 7 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 3 of the chain permit-queue-6 |
| `E+0x3186f84` | x8 | `290372d -> 2af5dd9` | offset | line 4 of the permit (nativeQueue): test 2 of the chain permit-queue-4 |
| `E+0x3197224` | x11 | `2e2ed42 -> 2e2ee21` | offset | line 2 of the permit (nativeQueue): test 4 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 5 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 1 of the chain permit-queue-6 |
| `E+0x31a4cc8` | x7 | `3520642 -> 3520585` | offset | line 2 of the permit (nativeQueue): test 1 of the chain permit-queue-2 |
| `E+0x31d4680` | x10 | `28df232 -> 28df30f`, `2754337 -> 2754404` | offset | line 2 of the permit (nativeQueue): test 2 of the chain permit-queue-2; line 3 of the permit (nativeQueue): test 1 of the chain permit-queue-3; line 4 of the permit (nativeQueue): test 2 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 2 of the chain permit-queue-6 |
| `E+0x31ddf2c` | x27 | `27a81f6 -> 28ab158`, `2868db5 -> 2868ced` | offset | line 1 of the permit (nativeQueue): test 1 of the chain permit-queue-1; the age of the authorisation (nativeAuthorizationValid): test 1 of the chain time-valid |
| `E+0x32282b4` | x19 | `2de26f8 -> 2de2630`, `2baf204 -> 2baf13e`, `2ad9f02 -> 2ad9e3f` | offset | line 2 of the permit (nativeQueue): test 3 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 4 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 2 of the chain permit-queue-6; the signature of the lease (nativeAuthorize): test 3 of the chain sig-authorize |
| `E+0x3288c18` | x23 | `32718ed -> 32719a8` | offset | line 1 of the permit (nativeQueue): test 2 of the chain permit-queue-1; line 2 of the permit (nativeQueue): test 3 of the chain permit-queue-2; line 3 of the permit (nativeQueue): test 2 of the chain permit-queue-3; line 4 of the permit (nativeQueue): test 3 of the chain permit-queue-4; line 5 of the permit (nativeQueue): test 2 of the chain permit-queue-5; line 6 of the permit (nativeQueue): test 3 of the chain permit-queue-6 |
| `E+0x328b770` | x28 | `3321fe8 -> 3321f1a` | offset | line 1 of the permit (nativeQueue): test 3 of the chain permit-queue-1; line 3 of the permit (nativeQueue): test 3 of the chain permit-queue-3; line 5 of the permit (nativeQueue): test 3 of the chain permit-queue-5 |
| `E+0x3291cfc` | x4 | `292a850 -> 292a77f`, `2a2a832 -> 2a2a771` | offset | line 2 of the permit (nativeQueue): test 2 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 3 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 3 of the chain permit-queue-6; the signature of the lease (nativeAuthorize): test 3 of the chain sig-authorize |
| `E+0x3292294` | x3 | `2cb2ea6 -> 27a0612` | address | line 2 of the permit (nativeQueue): test 1 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 1 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 1 of the chain permit-queue-6 |
| `E+0x332c9ac` | x2 | `290a520 -> 290a43f` | offset | the signature of the lease (nativeAuthorize): test 4 of the chain sig-authorize |
| `E+0x339c5d8` | x7 | `36ba670 -> 36ba5a9` | offset | line 2 of the permit (nativeQueue): test 5 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 6 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 2 of the chain permit-queue-6 |
| `E+0x34224f0` | x7 | `277b366 -> 277b2a3` | offset | the signature of the lease (nativeAuthorize): test 2 of the chain sig-authorize |
| `E+0x34697c4` | x12 | `2de7ad1 -> 2de7a20` | address | the signature of the lease (nativeAuthorize): test 4 of the chain sig-authorize |
| `E+0x3487cc8` | x29 | `301209c -> 3011fc5` | offset | the signature of the lease (nativeAuthorize): test 1 of the chain sig-authorize |
| `E+0x34e5c14` | x14 | `29d7b4a -> 29d7a87`, `2ae585c -> 2ae5795` | offset | line 6 of the permit (nativeQueue): test 5 of the chain permit-queue-6; the signature of the lease (nativeAuthorize): test 1 of the chain sig-authorize |
| `E+0x360b49c` | x23 | `2e87d19 -> 290c2ff` | offset | line 6 of the permit (nativeQueue): test 4 of the chain permit-queue-6 |
| `E+0x362e308` | x27 | `32890b4 -> 3288fdc` | offset | line 4 of the permit (nativeQueue): test 1 of the chain permit-queue-4 |
| `E+0x375f790` | x29 | `2c69416 -> 2c6934c` | offset | the signature of the lease (nativeAuthorize): test 4 of the chain sig-authorize |

**Not converged** (their stubs are not in the table): time-begin, time-queue.

Found there, for the record:
  - E+0x32282b4 (x19): 2d0a5ae -> 2d0a77c - the age of the authorisation (nativeBeginExecution): test 1 of the chain time-begin
  - E+0x24591a4 (x14): 34a72fd -> 3432b04 - the age of the authorisation (nativeQueue): test 6 of the chain time-queue
  - E+0x2fd282c (x6): 35fcd97 -> 35fce50, 2d3349f -> 2d33554 - the age of the authorisation (nativeQueue): test 2 of the chain time-queue
  - E+0x31ddf2c (x27): 2868db5 -> 2868ced - the age of the authorisation (nativeQueue): test 1 of the chain time-queue
  - E+0x34e5c14 (x14): 29d7b4a -> 29d7a87 - the age of the authorisation (nativeQueue): test 5 of the chain time-queue
  - E+0x360b49c (x23): 2e87d19 -> 290c2ff - the age of the authorisation (nativeQueue): test 4 of the chain time-queue

The genuine runs with this table are checked by the next job (verify): same end, same stream.

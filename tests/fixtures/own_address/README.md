# Calls that only read their own address

`x86_64.elf` and `x86_64.exe` are made up: hand-written x86-64 code whose
functions begin with a call of the next instruction, `call $+5; pop rax`, and
use the address it reads. They are for analysis only and are never run.

`python generate.py FOLDER` writes both files, byte for byte: no compiler or
linker is involved.

`x86_64.elf` (symbols with sizes, a `.plt` stub of `abort`):

- `self_abort` (0x401000): `call $+5; pop rax; lea rcx, [rax+16];
  mov [rdi], rcx; test esi, esi; je +3; mov [rdi+8], esi; call abort`
- `plain_abort` (0x401020): the same without the call and the `pop`
- `self_returns` (0x401040): as `self_abort`, with `ret` in place of the last
  call
- `_start` (0x401060): calls `self_returns`

`x86_64.exe` (no symbols, a `.pdata` row for every function) has the same with
`sub rsp, 40`, the arguments of the Microsoft convention and
`call [ExitProcess]`: 0x140001000, 0x140001030, 0x140001050 and 0x140001070,
which calls the third and then the first.

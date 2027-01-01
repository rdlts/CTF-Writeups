# Long Timer

### Date: 25/12/2026

---

**Challenge**: You can have the flag… after you wait 1215752191 seconds.

---

Another ZIP `long_timer_1_elf.zip`, and as expected, `7z x long_timer_1_elf.zip` gives an ELF `long_timer_1`.

Straight into IDA.

```c
// local variable allocation has failed, the output may be wrong!
int __fastcall main(int argc, const char **argv, const char **envp)
{
  int i; // [rsp+Ch] [rbp-4h]

  for ( i = 1215752191; i > 0; --i )
  {
    system(command: "clear");
    printf(format: "Timer: ");
    printf(format: "%d\n", i);
    usleep(useconds: 0xF4240u);
  }
  flag(a1: *(_QWORD *)&argc, a2: argv, a3: envp);
  return 0;
}
```

The `flag` function doesn't actually takes any parameters, and only call functions `f0`, `f1`, ..., `f15` to set characters for the flag, then prints out the flag.

So the objective here is to skip the for loop and go straight to `flag`. Let's `checksec` first.

```sh
$ checksec long_timer_1
[*] '/tmp/tmp.mA8Bbun78X/dropper_1_lin/long_timer_1'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        PIE enabled
    Stripped:   No
```

It is PIE (Position-Independent Executable), which makes addresses random at runtime, bases on a constant offset to PIE-base.

So I can't take static addresses... Then I'll just take runtime addresses!

I'll be debugging with `pwndbg` and setting the `rip` to be the runtime address of where `main` calls `flag`, so that it'll skip the for loop.

```sh
$ pwndbg long_timer_1

...

pwndbg> start

...

pwndbg> disass main
Dump of assembler code for function main:
   0x00005555555554b2 <+0>:     push   rbp
   0x00005555555554b3 <+1>:     mov    rbp,rsp
   0x00005555555554b6 <+4>:     sub    rsp,0x10
=> 0x00005555555554ba <+8>:     mov    DWORD PTR [rbp-0x4],0x4876e7ff
   0x00005555555554c1 <+15>:    jmp    0x55555555550d <main+91>
   0x00005555555554c3 <+17>:    lea    rax,[rip+0xb3a]        # 0x555555556004
   0x00005555555554ca <+24>:    mov    rdi,rax
   0x00005555555554cd <+27>:    call   0x555555555040 <system@plt>
   0x00005555555554d2 <+32>:    lea    rax,[rip+0xb31]        # 0x55555555600a
   0x00005555555554d9 <+39>:    mov    rdi,rax
   0x00005555555554dc <+42>:    mov    eax,0x0
   0x00005555555554e1 <+47>:    call   0x555555555050 <printf@plt>
   0x00005555555554e6 <+52>:    mov    eax,DWORD PTR [rbp-0x4]
   0x00005555555554e9 <+55>:    mov    esi,eax
   0x00005555555554eb <+57>:    lea    rax,[rip+0xb20]        # 0x555555556012
   0x00005555555554f2 <+64>:    mov    rdi,rax
   0x00005555555554f5 <+67>:    mov    eax,0x0
   0x00005555555554fa <+72>:    call   0x555555555050 <printf@plt>
   0x00005555555554ff <+77>:    mov    edi,0xf4240
   0x0000555555555504 <+82>:    call   0x555555555070 <usleep@plt>
   0x0000555555555509 <+87>:    sub    DWORD PTR [rbp-0x4],0x1
   0x000055555555550d <+91>:    cmp    DWORD PTR [rbp-0x4],0x0
   0x0000555555555511 <+95>:    jg     0x5555555554c3 <main+17>
   0x0000555555555513 <+97>:    call   0x555555555475 <flag>
   0x0000555555555518 <+102>:   mov    eax,0x0
   0x000055555555551d <+107>:   leave
   0x000055555555551e <+108>:   ret
End of assembler dump.
pwndbg> set $rip=0x555555555513
pwndbg> c
Continuing.
ReRange{5kip_7he_5leep_3ac1bc96}
```

That's it.

### Flag: ReRange{5kip_7he_5leep_3ac1bc96}
# Fake Checks 1

### Date: 25/12/2026

---

**Challenge**: This program terminates no matter what, can you patch the checks? Make use of the strings.

---

As expected, a ZIP `dist_lin.zip`, extracting with with `7z x dist_lin.zip` gives a folder `dist_lin` containing the ELF file `fake_checks_1_linux`.

Let's see in IDA.

```c
void __fastcall __noreturn main(int a1, char **a2, char **a3)
{
  puts(s: "ReRange : Patch The Branches 1\n\n");
  sub_1350();
}
```

Alright, further into `sub_1350`.

```c
void __noreturn sub_1350()
{
  puts(s: "[*] Performing Hypervisor check...");
  sub_1159(a1: "Hypervisor detected.");
}
```

Alright... Further I guess...

```c
void __fastcall __noreturn sub_1159(const char *a1)
{
  puts(s: "\n=== ACCESS DENIED ===");
  puts(s: a1);
  exit(status: 1);
}
```

...

Well, at least it matches the descript of always exiting.

Skimming through the functions list in IDA, there seems to be a bunch of unused, and very important, functions.

```c
int sub_130A()
{
  char v1[64]; // [rsp+0h] [rbp-40h] BYREF

  sub_11F4(a1: (__int64)v1, a2: 0x40u);
  puts(s: "\n=== SUCCESS ===");
  return printf(format: "FLAG: %s\n\n", v1);
}
```

So the challenge wants me to redirect `main` to `sub_130A` instead of `sub_1350`, I see...

Like with the last challenge, I'll use `pwndbg` and set the `rip` to the address of `sub_130A` (which is highly likely to cause a crash due to me calling it directly instead of through a `call sub_130A`).

`checksec` first.

```sh
$ checksec fake_checks_1_linux
[*] '/tmp/tmp.mA8Bbun78X/dist_lin/fake_checks_1_linux'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        PIE enabled
```

Alright, so I need runtime addresses, got it.

Wait, why is there no mention of Stripped...

```sh
$ pwndbg fake_checks_1_linux

...

pwndbg> start

...

pwndbg> disass main
❌️ No symbol "main" in current context.
```

Uh oh...

Nah I'm just joking, this is just a local challenge, so I can just get the PIE-base easily.

```sh
pwndbg> info proc mapping
process 170371
Mapped address spaces:

Start Addr         End Addr           Size               Offset             Perms File
0x0000555555554000 0x0000555555555000 0x1000             0x0                r--p  /tmp/tmp.Y1INPIjLIJ/dist_lin/fake_checks_1_linux
0x0000555555555000 0x0000555555556000 0x1000             0x1000             r-xp  /tmp/tmp.Y1INPIjLIJ/dist_lin/fake_checks_1_linux
0x0000555555556000 0x0000555555557000 0x1000             0x2000             r--p  /tmp/tmp.Y1INPIjLIJ/dist_lin/fake_checks_1_linux
0x0000555555557000 0x0000555555558000 0x1000             0x2000             r--p  /tmp/tmp.Y1INPIjLIJ/dist_lin/fake_checks_1_linux
0x0000555555558000 0x0000555555559000 0x1000             0x3000             rw-p  /tmp/tmp.Y1INPIjLIJ/dist_lin/fake_checks_1_linux
0x00007ffff7dab000 0x00007ffff7dae000 0x3000             0x0                rw-p
0x00007ffff7dae000 0x00007ffff7dd6000 0x28000            0x0                r--p  /usr/lib/x86_64-linux-gnu/libc.so.6
0x00007ffff7dd6000 0x00007ffff7f3e000 0x168000           0x28000            r-xp  /usr/lib/x86_64-linux-gnu/libc.so.6
0x00007ffff7f3e000 0x00007ffff7f91000 0x53000            0x190000           r--p  /usr/lib/x86_64-linux-gnu/libc.so.6
0x00007ffff7f91000 0x00007ffff7f95000 0x4000             0x1e3000           r--p  /usr/lib/x86_64-linux-gnu/libc.so.6
0x00007ffff7f95000 0x00007ffff7f97000 0x2000             0x1e7000           rw-p  /usr/lib/x86_64-linux-gnu/libc.so.6
0x00007ffff7f97000 0x00007ffff7fa4000 0xd000             0x0                rw-p
0x00007ffff7fbc000 0x00007ffff7fbe000 0x2000             0x0                rw-p
0x00007ffff7fbe000 0x00007ffff7fc2000 0x4000             0x0                r--p  [vvar]
0x00007ffff7fc2000 0x00007ffff7fc4000 0x2000             0x0                r--p  [vvar_vclock]
0x00007ffff7fc4000 0x00007ffff7fc6000 0x2000             0x0                r-xp  [vdso]
0x00007ffff7fc6000 0x00007ffff7fc7000 0x1000             0x0                r--p  /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
0x00007ffff7fc7000 0x00007ffff7ff0000 0x29000            0x1000             r-xp  /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
0x00007ffff7ff0000 0x00007ffff7ffb000 0xb000             0x2a000            r--p  /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
0x00007ffff7ffb000 0x00007ffff7ffd000 0x2000             0x35000            r--p  /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
0x00007ffff7ffd000 0x00007ffff7ffe000 0x1000             0x37000            rw-p  /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
0x00007ffff7ffe000 0x00007ffff7fff000 0x1000             0x0                rw-p
0x00007ffffffdd000 0x00007ffffffff000 0x22000            0x0                rw-p  [stack]
```

So the PIE-base is 0x0000555555554000, with static address of `sub_130A` being, well, 0x130A.

As you probably have (or not) known that: `runtime_address = PIE_base + static_address`.

So runtime address of `sub_130A` is 0x0000555555554000 + 0x130A = 0x000055555555530A

```sh
pwndbg> set $rip=0x000055555555530A
pwndbg> c
Continuing.

=== SUCCESS ===
FLAG: ReRange{3z_p47ch_m3_b6c9a1ff7c9}

...

Program received signal SIGSEGV (fault address: 0x1).
```

Crashed, as expected, but I still got the flag though!

### Flag: ReRange{3z_p47ch_m3_b6c9a1ff7c9}

---

### Note

This seems to be an unintended way to get the flag? Even the flag name tells me to patch it, but setting `rip` is way faster than patching though.
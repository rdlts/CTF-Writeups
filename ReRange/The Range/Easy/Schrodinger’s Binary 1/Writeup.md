# Schrodinger’s Binary 1

### Date: 26/12/2026

---

**Challenge**: To run this executable use a debugger. To crash this executable use a debugger. Bypass the anti debugging trick.

---

This challenge only has an EXE `schrodingers_binary.exe`, so `pwndbg` is out of the table...

IDA still works well though!

```c
int __fastcall main(int argc, const char **argv, const char **envp)
{
  _main();
  if ( IsDebuggerPresent() )
  {
    puts_0(Buffer: "Debugger detected, continuing...");
    if ( IsDebuggerPresent() )
    {
      printf(_Format: "Hold on, crashing...");
      crash_now();
    }
    if ( !IsDebuggerPresent() )
      puts_0(Buffer: "Keep your debugger attached for this challenge!");
    flag();
    return 0;
  }
  else
  {
    puts_0(Buffer: "You must have a debugger attached to start this program...");
    return 1;
  }
}
```

It seems to want me to put `rip` to the call `flag` address. Let's check `flag`.

```c
__int64 flag()
{
  char v0; // bl
  char v1; // al
  int v3; // [rsp+2Ch] [rbp-74h] BYREF
  char Buffer[48]; // [rsp+30h] [rbp-70h] BYREF
  char v5; // [rsp+97h] [rbp-9h]
  unsigned __int64 i; // [rsp+98h] [rbp-8h]

  v3 = 324508639;
  for ( i = 0; i <= 0x1F; ++i )
  {
    v5 = 31 * i + 7;
    v0 = ct.0[i];
    v1 = ks(a1: &v3);
    Buffer[i] = v5 ^ v0 ^ v1;
  }
  Buffer[32] = 0;
  puts_0(Buffer: "FLAG:");
  puts_0(Buffer);
  memset(Buffer, 0, 0x20u);
  return 0;
}
```

It just prints out the flag.

Alright, so for debugging with EXE, the best tool for it is probably `x64dbg`, which is what I'll be using.

Let's go to `main`.

![main](./main.png)

From what I can see, this program is using PIE. But PIE always (on both ELF and EXE) leaves 3 LSB to be 0. So taking a look at the static addresses:

![static address of flag call](./static-address-of-flag.png)

I can guess that the address of `flag` call will be at 0x00007FF69AEA161C.

![right here!!!](./here.png)

Which is right here! I'll set `rip` to 0x00007FF69AEA161C.

Moving further inside `flag` I will also set breakpoints at both `puts_0(Buffer: "FLAG:")` and `puts_0(Buffer)`.


![2puts](./2puts.png)

And let's run.

![flag](./flag.png)

There we go!

### Flag: ReRange{4nti_ant1_debugging_cf5}

---

### Note

[`x64dbg`](https://x64dbg.com/)
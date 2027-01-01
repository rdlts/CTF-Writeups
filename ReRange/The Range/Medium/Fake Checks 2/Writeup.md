# Fake Checks 2

### Date: 31/12/2026

---

**Challenge**: This program terminates no matter what, can you patch the checks and get the flag?

---

This one is like the others, a ZIP `dist_lin-1.zip` that when `7z x dist_lin-1.zip` will gives the challenge, `fake_checks_2_linux`.

Throw it straight into IDA.

```c
__int64 __fastcall main(unsigned int a1, char **a2, char **a3)
{
  puts(s: "ReRange : Patch the Branches 2\n\n");
  sub_13C3();
  sub_141E(a1, a2);
  sub_14B6();
  sub_1518();
  sub_15B6();
  sub_155F();
  return 0;
}
```

As expected, a few of these branches might be an exit for the program, the task here is to exterminate them.

Last time, I just set `rip` to whatever I want, now there are like 3000 branches so yea, it's better to actually patch it.

Let's examine each of these functions.

Starting with `sub_13C3`.

```c
void __noreturn sub_13C3()
{
  sub_1197();
}
```

```c
void __noreturn sub_1197()
{
  exit(status: 1);
}
```

Got the first target here: `sub_1197`.

Next up is `sub_141E`.

```c
void __fastcall __noreturn sub_141E(int a1, const char **a2)
{
  const char *v2; // rax
  size_t v3; // rax
  unsigned int v4; // [rsp+14h] [rbp-Ch]
  char *s; // [rsp+18h] [rbp-8h]

  if ( a1 > 0 && a2 != nullptr && *a2 != nullptr )
    v2 = *a2;
  else
    v2 = (const char *)&unk_2040;
  s = (char *)v2;
  v3 = strlen(s: v2);
  v4 = sub_1200(a1: s, a2: v3);
  dword_4038 ^= sub_11C1(a1: v4);
  sub_1197();
}
```

The same `sub_1197` again with 2 new functions: `sub_1200` and `sub_11C1`. Let's see...

```c
__int64 __fastcall sub_1200(__int64 a1, unsigned __int64 a2)
{
  unsigned __int64 i; // [rsp+10h] [rbp-10h]
  unsigned int v6; // [rsp+1Ch] [rbp-4h]
  unsigned int v7; // [rsp+1Ch] [rbp-4h]

  v6 = 0xA5A5A5A5;
  for ( i = 0; i < a2; ++i )
  {
    v7 = (*(unsigned __int8 *)(a1 + i) + 17 * i) ^ v6;
    v6 = (73244475 * v7) ^ sub_11A5(a1: v7, a2: 3);
  }
  return v6;
}
```

```c
__int64 __fastcall sub_11A5(int a1, char a2)
{
  return (unsigned int)__builtin_rotateleft32(a1, a2 & 0x1F);
}
```

`sub_1200` is safe, onto `sub_11C1`.

```c
__int64 __fastcall sub_11C1(unsigned int a1)
{
  unsigned int v2; // [rsp+0h] [rbp-4h]

  v2 = -2073254261 * (((2146121005 * (HIWORD(a1) ^ a1)) >> 15) ^ (2146121005 * (HIWORD(a1) ^ a1)));
  return HIWORD(v2) ^ v2;
}
```

Safe as well.

Onto `sub_14B6`.

```c
void __noreturn sub_14B6()
{
  sub_1179(a1: 25);
  sub_11C1(a1: dword_4038);
  sub_1197();
}
```

`sub_1197` again, how about the 2 functions above it.

```c
int __fastcall sub_1179(int a1)
{
  return usleep(useconds: 1000 * a1);
}
```

```c
__int64 __fastcall sub_11C1(unsigned int a1)
{
  unsigned int v2; // [rsp+0h] [rbp-4h]

  v2 = -2073254261 * (((2146121005 * (HIWORD(a1) ^ a1)) >> 15) ^ (2146121005 * (HIWORD(a1) ^ a1)));
  return HIWORD(v2) ^ v2;
}
```

All safe.

Next is `sub_1518`.

```c
void __noreturn sub_1518()
{
  sub_1197();
}
```

`sub_1197` for the third time!

NEXT! `sub_15B6`!

```c
int sub_15B6()
{
  char v1[64]; // [rsp+0h] [rbp-40h] BYREF

  sub_12DF(a1: v1, a2: 64);
  return printf(format: "%s\n\n", v1);
}
```

```c
__int64 __fastcall sub_12DF(__int64 a1, unsigned __int64 a2)
{
  unsigned __int64 i; // [rsp+28h] [rbp-8h]

  if ( a2 < 0x21 )
    sub_1197();
  for ( i = 0; i < 0x20; ++i )
    *(_BYTE *)(i + a1) = (7 * i - 91) ^ sub_12AA(a1: byte_2020[i] ^ 0x3Cu, a2: (unsigned int)(i % 7) + 1);
  *(_BYTE *)(a1 + 32) = 0;
  return a1 + 32;
}
```

Let's check the function that is NOT `sub_1197`...

```c
__int64 __fastcall sub_12AA(unsigned __int8 a1, char a2)
{
  return ((int)a1 >> (a2 & 7)) | (a1 << (8 - (a2 & 7)));
}
```

So still only `sub_1197`... Final one: `sub_155F`.

```c
void __noreturn sub_155F()
{
  sub_1197();
}
```

Ok ok I think what the challenge wants me to patch here.

Now let's mention a few important opcodes:
- `90`: NOP, No-operation, self-explanatory.
- `C9`: leave, which first do `rsp = rbp` and then `pop rbp`, sliding `rsp` to the return address and restoring previous `rbp`.

```
Stack before leave:
         ┌───────────────────────┐
A() ---> │previous return address│
         ├───────────────────────┤
         │     previous rbp      │
         ├───────────────────────┤
         │         varA1         │
         ├───────────────────────┤
         │         varA2         │
         ├───────────────────────┤
B() ---> │  A's return address   │ 
         ├───────────────────────┤
         │        A's rbp        │ <--- rbp (value is A's rbp, address is B's rbp)
         ├───────────────────────┤
         │         varB1         │
         ├───────────────────────┤
         │         varB2         │
         ├───────────────────────┤
         │         varB3         │ <--- rsp
         └───────────────────────┘

Stack after leave:
         ┌───────────────────────┐
A() ---> │previous return address│
         ├───────────────────────┤
         │     previous rbp      │ <--- rbp (value is previous rbp, address is A's rbp)
         ├───────────────────────┤
         │         varA1         │
         ├───────────────────────┤
         │         varA2         │
         ├───────────────────────┤
B() ---> │  A's return address   │ <--- rsp
         ├───────────────────────┤
         │        A's rbp        │
         ├───────────────────────┤
         │         varB1         │
         ├───────────────────────┤
         │         varB2         │
         ├───────────────────────┤
         │         varB3         │
         └───────────────────────┘
```

- `C3`: ret, return, which makes `rip = [rsp]`, putting value of `rsp` into `rip` (and `rip` is the instruction pointer if you didn't already know).


And looking at `sub_1197`:

```c
void __noreturn sub_1197()
{
  exit(status: 1);
}
```

The goal here is just to patch the `exit` and makes it:

```c
void __noreturn sub_1197()
{
  return;
}
```

By chaining leave + ret + NOP.

First, find where it is.

![here](./find.png)

Then, patch it.

![patch](./patch.png)

Lastly, save the patched program and run it.

```sh
$ ./fake_checks_2_linux
ReRange : Patch the Branches 2


ReRange{p47ch_7h3_br4nch3s_f3d5}
```

### Flag: ReRange{p47ch_7h3_br4nch3s_f3d5}
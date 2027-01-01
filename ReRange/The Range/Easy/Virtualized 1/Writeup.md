# Virtualized 1

### Date: 28/12/2026

---

**Challenge**: This program executes a small virtual machine. Understand the instruction set to recover the flag.

---

A ZIP file `dist.zip`, extracting with `7z x dist.zip` pumps out a folder `dist` with an ELF `virtualized_1`.

Another victim of IDA.

```c
__int64 __fastcall main(int a1, char **a2, char **a3)
{
  sub_1186(a1: &unk_2020, a2: 84, a3);
  puts(s: "VM execution finished.");
  return 0;
}
```

![what is this](./unk_2020.png)

`unk_2020` seems to just be an array with a bunch of int in it, alright I'll keep track of that...

Further into `sub_1186`.

```c
unsigned __int64 __fastcall sub_1186(__int64 a1, unsigned __int64 a2)
{
  __int64 v2; // rax
  unsigned __int64 result; // rax
  __int64 v4; // rax
  _BYTE v7[262]; // [rsp+10h] [rbp-110h] BYREF
  unsigned __int8 v8; // [rsp+116h] [rbp-Ah]
  unsigned __int8 v9; // [rsp+117h] [rbp-9h]
  unsigned __int64 v10; // [rsp+118h] [rbp-8h]

  sub_1139(a1: v7);
  v10 = 0;
  while ( 1 )
  {
    result = v10;
    if ( v10 >= a2 )
      break;
    v2 = v10++;
    v9 = *(_BYTE *)(a1 + v2);
    result = v9;
    if ( v9 != 3 )
    {
      if ( v9 != 1 )
        return result;
      v4 = v10++;
      v8 = *(_BYTE *)(a1 + v4);
      v7[261] = v8 ^ 0x55;
      sub_1152(a1: v7, a2: v8 ^ 0x55u);
    }
  }
  return result;
}
```

`_BYTE v7[262]` seems to just be a string with 262 characters, possibly the flag?

It is put inside `sub_1139`, let's see what it is.

```c
__int64 __fastcall sub_1139(__int64 a1)
{
  *(_DWORD *)(a1 + 256) = 0;
  return a1;
}
```

It puts a `\0` at `v7[256]`, essentially locking `v7` into a string with 256 characters.

With that out of the way, it's time to look inside the main logic:

```c
v10 = 0;
while ( 1 )
{
  result = v10;
  if ( v10 >= a2 )
    break;
  v2 = v10++;
  v9 = *(_BYTE *)(a1 + v2);
  result = v9;
  if ( v9 != 3 )
  {
    if ( v9 != 1 )
      return result;
    v4 = v10++;
    v8 = *(_BYTE *)(a1 + v4);
    v7[261] = v8 ^ 0x55;
    sub_1152(a1: v7, a2: v8 ^ 0x55u);
   }
}
return result;
```

`result` seems to be kinda useless, as `main` just calls `sub_1186` without storing it's return value anywhere.

And inside `sub_1152`:

```c
__int64 __fastcall sub_1152(__int64 a1, char a2)
{
  __int64 result; // rax

  LODWORD(result) = *(_DWORD *)(a1 + 256);
  *(_DWORD *)(a1 + 256) = result + 1;
  result = (int)result;
  *(_BYTE *)(a1 + (int)result) = a2;
  return result;
}
```

"essentially locking `v7` into a string with 256 characters" I take back my words.

```c
LODWORD(result) = *(_DWORD *)(a1 + 256);
*(_DWORD *)(a1 + 256) = result + 1;
```

Is essentially `v7[256]++`.

Also the `result` also isn't stored anywhere in `sub_1186`!

Well, damn, might as well just reconstruct the code so it's actually readable.

Let's call `unk_2020` `ENC`.

```c
int i = 0;
while (i < 84) {
    int current = ENC[i];
    i++;
    if (current != 3) {
        if (current != 1) return 0;

        int next = ENC[i];
        i++;
        flag[256]++;
        flag[flag[256]] = next ^ 0x55;
    }
}
```

`flag[256]` seems to be the length of the flag, and the `flag` starts from 1, as `flag[256]++` runs first.

So simplifying it down, the condition is:
- `current == 3`: NOP.
- `current == 1`: Add the character to the flag.
- Anything else: Exit.

This is easily rewritable in Python.

```c
ENC = list(bytes.fromhex("0107030130030301070134013B03013201300303012E012301380303010A0160030121013401210166030303010A013B0301650162010A016003012101310303016501200121010A030301310160010337012800"))
flag = [0] * 262

i = 0
while (i < 84):
    current = ENC[i]
    i += 1
    if (current != 3):
        if (current != 1): 
            break
        next = ENC[i]
        i += 1
        flag[256] += 1
        flag[flag[256]] = next ^ 0x55

for i in flag[1:flag[256] + 1]:
    print(chr(i), end='')
```

```sh
$ python3 p.py
ReRange{vm_5tat3_n07_5td0ut_d5V
```

That format... can't be right...

...

...

...

Ok, after a bit of looking (and maybe bruteforcing the last part of the flag...), I've noticed that...

![fix your chall!!!](./broken-chall.png)

The 3 being after the 1 just broke it, as 1 should be followed with a number, while 3 should be followed with either 1 or 3.

It NOP-ed out and hit 0x37 then breaks because it's supposed to exit the moment it hits something that isn't 1 or 3.

Soooooooo just by changing the order of that specific 1 and 3 I got the flag.

### Flag: ReRange{vm_5tat3_n07_5td0ut_d5b}

---

### Trivia

The first time doing this challenge I just use `pwndbg` put a break at the end of `sub_1186` to try and see if I can get the flag lol.

It also got me `ReRange{vm_5tat3_n07_5td0ut_d5V`.

Please fix this challenge!!! (Or may this was intended to punish those stupid `gdb` and `pwndbg` users, who knows...)
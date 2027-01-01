# Dropper 1 (C)

### Date: 25/12/2026

---

**Challenge**: This executable contains another executable. The flag logic lives in the embedded program. Extract it.

---

The challenge provides a ZIP file called `dropper_1_lin.zip`. Extracting it with `7z x dropper_1_lin.zip` gives me a folder named `dropper_1_lin`, which contains the`dropper_1` ELF file, the start of the challenge.

Let's inspect it with IDA.

```c
__int64 __fastcall main(int a1, char **a2, char **a3)
{
  if ( a1 > 1 )
  {
    if ( strlen(s: a2[1]) > 0x7F )
    {
      if ( (unsigned int)sub_401215() != 0 )
      {
        if ( (unsigned int)sub_40122E(a1: "./rr_helper.bin") != 0 )
        {
          sub_4012AD();
          return 0;
        }
        else
        {
          puts(s: "write failed");
          return 1;
        }
      }
      else
      {
        puts(s: "aborted");
        return 1;
      }
    }
    else
    {
      sub_4011F6(a1: 1);
      puts(s: "invalid key");
      return 1;
    }
  }
  else
  {
    sub_4011F6(a1: 1);
    puts(s: "usage: dropper_1 <key>");
    return 1;
  }
}
```

First and foremost, there are 3 paramaters passed into `main`, which seems to correspond to `argc`, `argv` and `envp`:
- `a1`: this is `argc`, which indicates the number of command-line arguments passed to the program.
- `a2`: this is `argv`, which is an array containing all the command-line arguments passed to the program.
- `a3`: and lastly, this is `envp`, which is also just an array containing all the environment variables passed to the program.
- Example: `VAR=123 ./program 1 a` will results in: `a1 = 3`, `a2 = ["./program", "1", "a"]`, `a3 = ["VAR=123"]`.

Taking a look at `sub_401215`:

```c
_BOOL8 sub_401215()
{
  return dword_407820 <= 1;
}
```

Shows just a simple boolean check?

![huh](./huh.png)

`dword_407820` seems to be uninitialized and inside `.bss`, which is guaranteed to contains 0 when the program starts, effectively making `dword_407820 = 0`.

So `sub_401215` always return `true`. Moving onto `sub_40122E`.

```c
__int64 __fastcall sub_40122E(const char *a1)
{
  FILE *s; // [rsp+18h] [rbp-8h]

  s = fopen(filename: a1, modes: "wb");
  if ( s == nullptr )
    return 0;
  fwrite(ptr: &unk_404060, size: 1u, n: (unsigned int)n, s);
  fclose(stream: s);
  chmod(file: a1, mode: 0x1EDu);
  return 1;
}
```

It opens `rr_helper.bin` and write binaries into the file, then `chmod 755 rr_helper.bin`

The binaries turn `rr_helper.bin` into an ELF file, pretty fitting with the description of the challenge.

![ELF](./binary.png)

So now the conditions to get `rr_helper.bin` is: `./dropper_1 STR` with `STR` being a string with its length longer than 0x7F (which means longer than 127).

```sh
$ ./rr_helper.bin AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
```

Alright, now that I got `rr_helper.bin`, let's also inspect it with IDA.

```c
_BOOL8 __fastcall main(int a1, char **a2, char **a3)
{
  _BYTE v4[64]; // [rsp+0h] [rbp-70h] BYREF
  _QWORD v5[4]; // [rsp+40h] [rbp-30h]
  char v6; // [rsp+67h] [rbp-9h]
  unsigned __int64 i; // [rsp+68h] [rbp-8h]

  v5[0] = 0xE4FAF8F1FECDFACDLL;
  v5[1] = 0xF7A8C0F7FCEBABFCLL;
  v5[2] = 0xACEFEFAFEDFBC0ACLL;
  v5[3] = 0xE2FCFBABAAA9C0EDLL;
  v6 = -97;
  for ( i = 0; i <= 0x1F; ++i )
    v4[i] = v6 ^ *((_BYTE *)v5 + i);
  v4[32] = 0;
  return (unsigned int)sub_401106(a1: v4, a2) == 0;
}
```

The logic is just: `v5[start -> end] ^ -97`. Let's write this in Python.

```py
ENC = list(bytes.fromhex("E4FAF8F1FECDFACDF7A8C0F7FCEBABFCACEFEFAFEDFBC0ACE2FCFBABAAA9C0ED"))
KEY = -97

for e in ENC:
    print(chr((KEY ^ e) & 0xFF), end='')
```

```sh
$ python3 p.py
{egnaReRh7_hct4c3pp0rd_3}cd456_r
```

Huh? isn't `egnaReR` just backward `ReRange`?

```sh
$ echo '{egnaReRh7_hct4c3pp0rd_3}cd456_r' | rev
r_654dc}3_dr0pp3c4tch_7hReRange{
```

Oh.

Just reorganize a bit and I'll get the final flag.

### Flag: ReRange{c4tch_7h3_dr0pp3r_654dc}

---

### Trivia

I won't lie, it took me an embarrasing amount of time to realize why `bytes.fromhex` wasn't working... It was because I was also copying the `LL`...
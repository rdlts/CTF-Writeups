# XOR Warmup

### Date: 29/12/2026

---

**Challenge**: I recovered this binary from a recent security incident. It needs a password, can you crack it?

---

A `xor_warmup_elf.zip` that when extracted will gives, you guess it, the `xor_warmup` ELF.

Throw it into IDA.

```c
int __fastcall main(int argc, const char **argv, const char **envp)
{
  char s[8]; // [rsp+0h] [rbp-90h] BYREF
  __int64 v5; // [rsp+8h] [rbp-88h]
  __int64 v6; // [rsp+10h] [rbp-80h]
  __int64 v7; // [rsp+18h] [rbp-78h]
  __int64 v8; // [rsp+20h] [rbp-70h]
  __int64 v9; // [rsp+28h] [rbp-68h]
  __int64 v10; // [rsp+30h] [rbp-60h]
  __int64 v11; // [rsp+38h] [rbp-58h]
  __int64 v12; // [rsp+40h] [rbp-50h]
  __int64 v13; // [rsp+48h] [rbp-48h]
  __int64 v14; // [rsp+50h] [rbp-40h]
  __int64 v15; // [rsp+58h] [rbp-38h]
  __int64 v16; // [rsp+60h] [rbp-30h]
  __int64 v17; // [rsp+68h] [rbp-28h]
  __int64 v18; // [rsp+70h] [rbp-20h]
  __int64 v19; // [rsp+78h] [rbp-18h]
  size_t v20; // [rsp+80h] [rbp-10h]
  size_t i; // [rsp+88h] [rbp-8h]

  *(_QWORD *)s = 0;
  v5 = 0;
  v6 = 0;
  v7 = 0;
  v8 = 0;
  v9 = 0;
  v10 = 0;
  v11 = 0;
  v12 = 0;
  v13 = 0;
  v14 = 0;
  v15 = 0;
  v16 = 0;
  v17 = 0;
  v18 = 0;
  v19 = 0;
  printf(format: "Enter flag: ");
  fflush(stream: stdout);
  if ( fgets(s, n: 128, stream: stdin) == nullptr )
    return 1;
  v20 = strcspn(s, reject: "\r\n");
  s[v20] = 0;
  if ( v20 == 32 )
  {
    for ( i = 0; i < v20; ++i )
    {
      if ( ((unsigned __int8)key[i % 6] ^ (unsigned __int8)s[i]) != obf_flag[i] )
        goto LABEL_4;
    }
    puts(s: "Correct!");
    return 0;
  }
  else
  {
LABEL_4:
    puts(s: "Nope.");
    return 0;
  }
}
```

This one:

```c
printf(format: "Enter flag: ");
fflush(stream: stdout);
if ( fgets(s, n: 128, stream: stdin) == nullptr )
  return 1;
```

Tells me that `s` is the the flag.

And this one:

```c
v20 = strcspn(s, reject: "\r\n");
s[v20] = 0;
if ( v20 == 32 )
```

Means the flag is 32 characters.

With that let's look at the main logic:

```c
if ( ((unsigned __int8)key[i % 6] ^ (unsigned __int8)s[i]) != obf_flag[i] )
  goto LABEL_4;
```

With:

```c
LABEL_4:
    puts(s: "Nope.");
    return 0;
```

Essentially making it:

```c
if (key[i % 6] ^ s[i] != obf_flag[i]) {
    puts("Nope.");
    return 0;
}
```

If you know anything about XOR, you'd probably know that: A ⊕ B = C -> C ⊕ B = A.

So just reverse it to get the flag: `key[i % 6] ^ obf_flag[i]`.

Now clicking on `key` and `obf_flag` will make IDA points to its data. Just copy it and decode.

```py
ENC = list(bytes.fromhex("21103C050F02160E1654133A04411C0914152C4C0857005210470B5503504608"))
KEY = list(map(ord, "sundae"))

for i in range(0, len(ENC)):
    print(chr(ENC[i] ^ KEY[i % 6]), end='')
```

```sh
$ python3 p.py
ReRange{x0r_w4rmup_9f3a7c2e1b55}
```

There we go.

### Flag: ReRange{x0r_w4rmup_9f3a7c2e1b55} 

---

### Trivia

This one was mad easy, how is it considered medium?
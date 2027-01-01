# EzRev

### Date: 13/12/2026

---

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

![ops pattern](./pattern.png)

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
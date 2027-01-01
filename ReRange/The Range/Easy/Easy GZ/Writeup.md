# Easy GZ

### Date: 25/12/2026

---

**Challenge**: I know the answer to the meaning of life. I don’t know why this script keeps telling me I’m wrong. There must be a bug, can you fix it? Its left me *deflated*.

---

The challenge gives me a `2_stages-1.zip`, and extracting it with `7z x 2_stages-1.zip` will provides a singular `2_stages.py` file.

Welp, let's see the code then.

```py
import builtins
import gzip

kadSAKJdu = b"""\x1f\x8b\x08\x00m\xd5\xc8h\x02\xff}N[\x0e\x830\x0c\xbbR\xeb$6|\x96B\xef\x7f$\x0c\xdb\xdf\xa4\xa9J\xe4\xc4\x8fT\x8d\x8b;\xbb\xbb\x14hq\xba2z\x1b9\xf2\xc8\xcc\x9e\x9b\x82\xf3\xc3\x00$\xa7\xd5\x8a\x05\xb4a'\xd1\xf4\x93\xf1MA\x8c6\xecz\x9f\x9a`\xd5\xa5\xc4\x06\x14X\xae\xce\x8bb\xe9\xb01\xcd_\xf1nj\xa9\x8c\xcb<\xad[\x11\xa2\xf14*Vt\x9d\x00v\xdf/N\xff\xae\xfe\xdc\x91\xa7\xf5d>\x8e\x1b5\xf4\xafE\xee\x00\x00\x00"""

print("Whats the answer to life, the universe and everything?\n")

exec(bytes.fromhex(gzip.decompress(kadSAKJdu).decode()).decode())
```

And like the description said, running it will tells the user that they're wrong.

```sh
$ python3 ./2_stages.py
Whats the answer to life, the universe and everything?

Wrong
```

That's quite rude :<

`exec` in Python will not execute a command-line prompts (shocking isn't it?!), it'll actually execute a Python block of code that has been converted to bytes.

To see what it's executing, I'll inspect the `bytes.fromhex(gzip.decompress(kadSAKJdu).decode()).decode()`.

```py
import gzip

kadSAKJdu = b"""\x1f\x8b\x08\x00m\xd5\xc8h\x02\xff}N[\x0e\x830\x0c\xbbR\xeb$6|\x96B\xef\x7f$\x0c\xdb\xdf\xa4\xa9J\xe4\xc4\x8fT\x8d\x8b;\xbb\xbb\x14hq\xba2z\x1b9\xf2\xc8\xcc\x9e\x9b\x82\xf3\xc3\x00$\xa7\xd5\x8a\x05\xb4a'\xd1\xf4\x93\xf1MA\x8c6\xecz\x9f\x9a`\xd5\xa5\xc4\x06\x14X\xae\xce\x8bb\xe9\xb01\xcd_\xf1nj\xa9\x8c\xcb<\xad[\x11\xa2\xf14*Vt\x9d\x00v\xdf/N\xff\xae\xfe\xdc\x91\xa7\xf5d>\x8e\x1b5\xf4\xafE\xee\x00\x00\x00"""

print(bytes.fromhex(gzip.decompress(kadSAKJdu).decode()).decode())
```

```sh
$ python3 ./2_stages.py
poiaogs = 41
JKDAHsl = "flag?"
if poiaogs == 42:
    print("ReRange{w4rn1ng_un5afe_3val_5e1}")
else:
    print("Wrong")
```

And that's why it's being rude!

### Flag: ReRange{w4rn1ng_un5afe_3val_5e1}
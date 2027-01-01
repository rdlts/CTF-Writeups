# Jump Hack

### Date: 29/12/2026

---

**Challenge**: Give yourself super jump to jump on top of the tall platform to find the flag.

---

A `ReArmed_Windows.zip` and `Extract here` seems to give the same game as the one in `Damage Hack`.

![goal](./goal.png)

Well, this one is just as simple as changing variables that affect player's ability to jump.

![this](./what-to-change.png)

Wait no why not just make my own flying debug mode?

![better](./actually-this-is-better.png)

Basically, when I press jump and my Y-axis velocity is negative, it turns positive (sending me up), and do the opposite when I'm flying and pressed jump again.

And just with a few flying up and down I can see the flag.

![flag](./yea.png)

### Flag: ReRange{5up3r_jum9_123456abcdef}

---

### Trivia

And yes, before you ask, you can still just change the `Target` health to 1f and shoot them to get the `Damage Hack` flag.
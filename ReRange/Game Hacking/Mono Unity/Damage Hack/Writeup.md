# Damage Hack

### Date: 29/12/2026

---

**Challenge**: Change the gun damage to destroy a target in the gun range and reveal the flag.

---

Alright, a `ReArmed_Windows.zip`, extracting it with `7z x ReArmed_Windows.zip` wi- nuh uh I'll be using Window this time. `Extract here` will give the game folder.

Welp, start playing I guess.

![goal](./goal.png)

That seems to be the goal, just change the target health to 1 so that I can one-shot and get the flag.

Let's open up dnSpyEx and put the `Assembly-CSharp.dll` in.

![sussy](./sus.png)

There's a suspiciously named class that seems to also suspiciously be what I wanted.

Just modify `maxHealth` to be 1f and compile it again, then hop on the game and start blasting.

![there we go](./flag.png)

### Flag: ReRange{v4lu3_f1nd3r_57dca915fc}
# are you human? — misc

Author / Team: niggæ  
Category: misc  
Difficulty: [not shown]  
Points: 100  

---

## 1. Challenge Overview

one line in the page's protocol notes paid off immediately: "The conductor carries its flux; the binary carries its law." that told me the checker was code buried in the page, not the wire drawing.

the page itself was a fake human check, and the description was a taunt:

> Thunder does not ask whether you are human.
>
> It asks whether you can prove it.
>
> One checkbox. One promise. Too many ways to be wrong.
>
> Go ahead. Convince the storm.

[challenge.zip](challenge.zip) held one file, [extracted/index.html](extracted/index.html). the checkbox guarded a 16-button record across three rounds. i needed three orders that satisfied the hidden checker before the page would hand over the receipt.

## 2. Initial Analysis

the "Other ways to verify" disclosure was the first thing i tried: "Keyboard: hold Space, release, then press Enter. Touch: hold, release, then tap. A storm needs time to gather; listen for two beats." the page's script backed it up, rejecting any release before 1900 ms. so i focused the checkbox, held Space for about two seconds, released, and pressed Enter.

![the checkbox after the hold and release](images/01-checkbox.png)

that opened the storm board: 16 numbered conductors, three rounds, and the rule "One visit per conductor, per round." the protocol notes named the checks:

> First, follow the connections. Then balance the ranks: four rows, four columns, both diagonals. Finally reconcile both maps. The conductor carries its flux; the binary carries its law.

then i looked at the buttons themselves. each carried `data-electrode` and `data-flux` attributes, and the wire diagram was an SVG full of `data-wire` attributes. searching the HTML for `weather-data` turned up a JSON block with a base64 WebAssembly module in `w`, plus `s`, `v`, `c`, and `archive` fields. `s`, `v`, and `c` looked like salt, IV, and ciphertext.

## 3. Methodology

### extracting the checker

the module came out with a short python snippet, and then `wasm-decompile` did the rest:

```bash
python3 - <<'PY'
import base64, json, re
html = open("extracted/index.html").read()
data = json.loads(re.search(r'id="weather-data">(.*?)</script>', html, re.S).group(1))
open("/tmp/storm.wasm", "wb").write(base64.b64decode(data["w"]))
PY
wasm-decompile /tmp/storm.wasm -o /tmp/storm.dcmp
```

a quick `wasm-objdump -x /tmp/storm.wasm` showed four exports:

```text
Export[4]:
 - func[0] <r> -> "r"
 - func[1] <p> -> "p"
 - func[2] <f> -> "f"
 - func[3] <k> -> "k"
```

those four exports made a tiny protocol. `r()` reset the state. `p(index, value)` wrote the 48 clicks at indices 0 through 47, then the 16 weights at 48 through 63, then the 16 adjacency masks at 64 through 79. `f()` checked the whole record. `k(0..15)` returned 16 little-endian 32-bit words, which the page packed into the 64-byte key material.

### recovering the hidden inputs

the hidden numbers were nowhere in the drawing. they were sitting in the button attributes:

```js
const weights = Array(16).fill(0);
const masks = Array(16).fill(0);
for (const e of document.querySelectorAll(".contact")) {
  weights[53 ^ Number(e.dataset.electrode)] = 197 * (167 ^ Number(e.dataset.flux)) & 255;
}
for (const e of document.querySelectorAll("[data-wire]")) {
  const t = 107 ^ Number(e.dataset.wire);
  masks[t >>> 4] |= 1 << (t & 15);
  masks[t & 15] |= 1 << (t >>> 4);
}
```

for the weights, `53 ^ electrode` turns the electrode value into a zero-based button index. the flux byte gets xor'd with `167`, multiplied by `197`, and truncated to a byte. three examples:

```text
button  electrode  flux  167^flux  197*(167^flux)&255
01      53         170   13        1
02      52         189   26        2
14      56         14    169       13
```

the full array, indexed by button `01` to `16`, is:

```text
1 2 11 6 3 5 8 15 9 14 12 10 4 13 16 7
```

that came out as a permutation of 1 through 16. the mask loop is an undirected adjacency bitset: `t` is split into a high nibble and a low nibble, and both bits are set.

for example, `107 ^ 106 = 1` gives the edge `01-02`, `107 ^ 100 = 15` gives `01-16`, and `107 ^ 23 = 124` gives high nibble 7, low nibble 12, or `08-13`. that last wire crosses other circles in the drawing, which is exactly why i trusted the attributes over the picture.

### the three checks

the decompiled `f()` did the real checking. it built a rank map for each 16-click group. for group `c`, it walked the clicks in order and set `rank_c[button] = position`, with positions starting at 0. it rejected a group unless all 16 buttons appeared exactly once.

each group also had to pass four weighted sums. for power `p` from 1 to 4:

```text
S_p = sum over position i of weights[button_i] * ((i + 1)^p mod 257) mod 257
```

the wasm computed `(i + 1)^p mod 257` one step at a time: start with `g = (i + 1) % 257`, then multiply by `i + 1` and reduce modulo 257 for each additional power.

then the four results went up against a target table. the 12 targets were stored as obfuscated 16-bit words at memory offset 1654. for target index `e = 4 * (round - 1) + (power - 1)`, the decode was:

```text
r = (e % 7) + 1
target[e] = ror16(enc[e], r) ^ ((e * 40503 + 27947) & 0xffff)
```

where `ror16(x, r)` rotates a 16-bit value right by `r` bits.

the decoded table is:

```text
round 1: 52 242 157 18
round 2: 0 173 113 209
round 3: 248 62 223 63
```

round 1 had one extra rule: every consecutive pair had to share a wire. the mask made that a bit test, `(masks[previous] >> next) & 1`.

round 2 mapped the round 2 buttons through the round 1 rank map and required a 4x4 grid with every row, column, and main diagonal summing to 30. round 3 used both rank maps and the weights to build a shortlist.

### the search

the three groups did not depend on each other, so i solved them one at a time with a depth-first backtracker. the trick was checking a necessary condition as early as possible:

```text
search(round, pos, used, order):
    if pos == 16:
        if weighted_sums_ok(round, order):
            return order
        return None
    for b in 0..15:
        if b in used:
            continue
        if round == 1 and pos > 0 and not adjacent(order[-1], b):
            continue
        if round == 2 and not partial_grid_ok(pos, b, order):
            continue
        if round == 3 and score(pos, b) > 4:
            continue
        result = search(round, pos + 1, used + {b}, order + [b])
        if result:
            return result
    return None
```

every pruning condition was necessary, so the search never threw away a valid order. adjacency cut round 1 immediately. round 2 rejected a branch as soon as a completed row, column, or diagonal missed 30. round 3 rejected each button at each position before recursing. the four weighted sums only got checked once a full group existed, because they depend on every position.

once the search found the orders, Playwright clicked them on the original page.

## 4. Exploitation / Solution

### round 1

round 1 was a path through the wire graph. `02 01 16` was the start, since those edges exist. the rest of the order had to keep sharing a wire and use all 16 buttons once.

![the board after clicking 02, 01 and 16](images/02-topology.png)

the backtracker came back with:

```text
02 01 16 14 05 04 07 06 15 08 13 10 11 12 09 03
```

that order is a Hamiltonian path through the decoded edges. i checked the four weighted sums with the same zero-based order:

```python
weights = [1, 2, 11, 6, 3, 5, 8, 15, 9, 14, 12, 10, 4, 13, 16, 7]
r1 = [1, 0, 15, 13, 4, 3, 6, 5, 14, 7, 12, 9, 10, 11, 8, 2]
print([sum(weights[b] * pow(i + 1, p, 257) for i, b in enumerate(r1)) % 257
       for p in range(1, 5)])
```

```text
[52, 242, 157, 18]
```

all four matched the round 1 targets.

### round 2

each button got a new value from its zero-based position in round 1. button `02` was 0, `01` was 1, `16` was 2, and so on. the next 16 clicks filled a 4x4 grid. every row, column, and diagonal had to sum to 30.

the magic constant fell out of the values. the round 1 ranks are a permutation of 0 through 15, so their total is `0 + 1 + ... + 15 = 120`. four equal rows therefore need `120 / 4 = 30` each. the checker also required the columns and both main diagonals to reach the same 30.

for example, the first four clicks `16 12 14 11` became the round 1 ranks `2 13 3 12`, and `2 + 13 + 3 + 12 = 30`.

![the round-one trace and the start of round two after the slash](images/03-round-two.png)

round 2's search returned:

```text
16 12 14 11 04 07 15 10 09 01 03 02 08 13 05 06
```

the full grid of round 1 ranks is:

```text
 2 13  3 12
 5  6  8 11
14  1 15  0
 9 10  4  7
```

all ten lines (four rows, four columns, two diagonals) sum to 30:

```python
grid = [[2, 13, 3, 12],
        [5, 6, 8, 11],
        [14, 1, 15, 0],
        [9, 10, 4, 7]]
assert all(sum(row) == 30 for row in grid)
assert all(sum(grid[i][j] for i in range(4)) == 30 for j in range(4))
assert sum(grid[i][i] for i in range(4)) == 30
assert sum(grid[i][3-i] for i in range(4)) == 30
```

```text
rows   30 30 30 30
cols   30 30 30 30
diags  30 30
```

### round 3

round 3 combined both maps.

the decompiled check took the weight of the current round 1 button and the next round 2 button as a base, then folded in the button's ranks from both rounds, three times its round 2 rank, and its weight times the position. the whole thing was reduced modulo 17, and a value of 4 or less passed:

```text
score(g, b) = ((weights[r1[g]] + weights[r2[(g + 1) % 16]]) % 17
               + rank1[b] + 3 * rank2[b] + weights[b] * g) % 17
pass if score <= 4
```

the `(g + 1) % 16` is a cyclic lookahead into round 2, so position 15 pairs round 1's last button with round 2's first. the `3 * rank2[b]` gives the round 2 position extra weight, and `weights[b] * g` couples the chosen button to its slot.

reducing modulo 17 puts each candidate in one of 17 buckets, and only the five lowest buckets pass, so the shortlist is roughly five seventeenths of the unused buttons at each position.

`14` is a good worked example. it was fourth in round 1 and third in round 2, so `rank1[14] = 3` and `rank2[14] = 2`. at position 0, the two weights in the first term are the weight of button `02` (2) and the weight of button `12` (10). the score is `((2 + 10) % 17 + 3 + 3*2 + 13*0) % 17 = 4`, so `14` was allowed first.

the final search produced:

```text
14 06 16 04 02 01 05 03 15 11 12 13 08 07 10 09
```

the full set of scores is:

```text
position  button  score
1         14      4
2         06      3
3         16      1
4         04      3
5         02      1
6         01      4
7         05      1
8         03      0
9         15      1
10        11      2
11        12      3
12        13      3
13        08      3
14        07      2
15        10      4
16        09      4
```

the last two positions also score 4, which is why the order looks tight at the end.

### the receipt

once the 48th click landed, the page called its `t()` helper with the transcript and the module's key material. the material is 64 bytes from `k(0..15)`. the helper builds the HKDF info from the label, a `0` byte, a null byte, and the 48-byte transcript:

```js
const label = new TextEncoder().encode("RAIJIN/THUNDER/v2\0");
const info = new Uint8Array(label.length + 2 + trace.length);
info.set(label);
info[label.length] = 48;
info.set(trace, label.length + 2);
```

then it derived an AES-GCM-256 key with HKDF-SHA256 from the `s` salt and that info, and decrypted the `c` ciphertext with the `v` IV and the `ARE YOU HUMAN?/v2` additional data:

```js
const key = await crypto.subtle.deriveKey(
  { name: "HKDF", hash: "SHA-256", salt: b64(s), info },
  hkdfKey, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
const flag = await crypto.subtle.decrypt(
  { name: "AES-GCM", iv: b64(v),
    additionalData: new TextEncoder().encode("ARE YOU HUMAN?/v2") },
  key, b64(c));
```

the trace is part of the HKDF info, and the module's material depends on the full checked record, so changing any click changes the key. AES-GCM then rejects the wrong key instead of returning plaintext.

![the flag after all 48 clicks](images/04-flag.png)

## 5. Flag

the page printed the flag after the last click, and the screenshot above shows it. to check the three orders independently, i replayed the same 48 values against the embedded module with WebCrypto. the 16-click and 32-click prefixes failed, and swapping the first two clicks failed too; only the full trace decrypted:

```text
round1 decrypt failed
round2 decrypt failed
round3 decrypt => RAIJIN{4n_3ch0_0w3s_n0th1ng_t0_th3_sky_11172026}
swapped first two failed
```

the exact value was:

```text
RAIJIN{4n_3ch0_0w3s_n0th1ng_t0_th3_sky_11172026}
```

## 6. Lessons Learned

"the binary carries its law" ended up being the shortcut. next time a page mentions a hidden binary, a checker, or a receipt, i would search the HTML for an embedded module before treating the board as a pure visual puzzle. `weather-data` was a plain JSON script tag, and the `w` field was the whole checker.

my first pass tried to read the path straight off the drawing. that was the wrong turn: wires that pass through other circles are easy to misread. switching to the `data-wire` attributes, xoring each value with `107`, and splitting the result into two nibbles turned the diagram into exact edges. the button numbers taught the same lesson. `data-electrode` and `data-flux` were not decoration; they hid a permutation of 1 through 16 through `197 * (167 ^ flux) & 255`.

the two rank maps were the part worth slowing down for. round 1's positions became round 2's grid values, and both rank maps fed round 3's shortlist.

the derivation `0 + ... + 15 = 120`, which makes each row `30`, gave round 2 its magic constant before any search. the modulo 17 shortlist gave round 3 a cheap per-position filter. a backtracking search with necessary conditions was enough; i did not enumerate all 16! orders. the four weighted sums were checked only after a complete group existed, because they depend on every position.

i verified the full trace against the module. i did not test the "Check legacy compatibility" button beyond reading its code; it only checks the round 1 path and then asks for a version 2 receipt, so it is not a shortcut. i also did not try to patch the wasm; decompiling it was enough to recover the rules.

## 7. References

- [WABT](https://github.com/WebAssembly/wabt), for `wasm-decompile` and `wasm-objdump`
- [Playwright](https://playwright.dev/), used to click the orders on the page
- [MDN Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API), used by the page's HKDF and AES-GCM receipt

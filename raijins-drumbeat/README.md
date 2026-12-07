# raijin's drumbeat — crypto

Author / Team: niggæ  
Category: crypto  
Difficulty: [not shown]  
Points: 100  

---

## 1. Challenge Overview

"keep every symbol" is the phrase that ended up carrying the whole solve, and it was sitting in the challenge description. raijin's drumbeat was a crypto challenge from Raijin CTF 2026: 100 points, author kuroshiro, flag format `RAIJIN{SECRETMESSAGE}`, and one file, [runes.pdf](runes.pdf). the description read:

> A storm gathers over an old script. Raijin's drums beat out a message, but only runes are left on the page, every one in its place. Listen past the thunder, keep every symbol, and the sky may tell you what it was saying.

"every one in its place" and "keep every symbol" turned out to be instructions, not atmosphere.

## 2. Initial Analysis

"keep every symbol" was the line i trusted first. if the transform depended on position, dropping a rune would shift everything after it, so i pulled the text layer and kept the body in reading order:

```bash
pdftotext -layout runes.pdf -
```

the output opened with a title and the subtitle `THUNDER · DRUMS · STORM`, then the rune body. the first line was:

```text
ᛁᛈᚷᚫᛉᚦᛂ ᚣᚱᛂᛚ ᛟᚹᛞᛗᚳᛉ ᛉᚦ ᚳᚪᚠᛏᛖᚳ ᚢᛏ ᚫᚫᚫᛟᛉᛟ ᛉᛋ
```

filtering to the 29-symbol alphabet dropped the latin title and subtitle and left exactly the rune body. the count came out at 568 runes, 29 distinct symbols, and 131 rune-words, and every word was unique. that made a simple substitution a bad bet. the first few row starts in the pdf also drifted (x=108.6, 113.1, 104.1, and 135.6), so there was no clean grid to read down either. the 29 symbols looked like the number worth following.

next i checked the index of coincidence at a few periods. for a stream of `N` symbols with counts `n_c`, `IC = sum(n_c * (n_c - 1)) / (N * (N - 1))`. a uniform stream over 29 symbols expects `IC = 1/29`, about 0.0345, and the whole stream gave 0.0344. split into 29 columns by position, the averaged column IC came to 0.0605, while period 58 gave 0.0582:

```text
IC all: 0.0344
period 29: 0.0605
period 58: 0.0582
```

that is the shape of a polyalphabetic cipher with period 29. each column is a Caesar shift of the same substitution, so the plaintext letter frequencies survive per column and the IC rises. repeated trigrams agreed: `ᚪᛠᛂ` at 231 and 347 (distance 116), `ᛇᛡᛉ` at 263 and 495 (232), `ᚷᛠᛉ` at 428 and 486 (58), `ᚢᛏᚫ` at 25 and 170 (145), and `ᛚᛈᛠ` at 297 and 500 (203). all those distances are multiples of 29, even though not every repeated trigram landed on a multiple, which is normal for a finite sample.

## 3. Methodology

my first guess was a period-29 Vigenère with an unknown shared substitution: `plaintext = substitution(rune) - key[position mod 29] mod 26`. i ran a joint hill-climb over the substitution and the 29 shifts, and it kept sliding into degenerate E-heavy solutions with fragments like `THE`, `LETTER`, and `ING`, but never a readable sentence. that was the expensive wrong turn. 29 key values plus a full substitution table left enough freedom to fit local fragments without the global message.

"every one in its place" kept nagging at me, and it pointed somewhere simpler: maybe the position itself was the key. if the runes used a progressive Caesar shift, the rune at position `p` had been shifted by `p`. reversing that means subtracting `p` from its alphabet index:

```text
j = (i - p) mod 29
```

where `i` is the zero-based index of the rune in the 29-symbol alphabet, which also gives the modulus. i tried that first, then the rune-alphabet Atbash, the involution `k = 28 - j`. the combined decode was:

```text
j = (i - p) mod 29
k = 28 - j
value = latin[k]
```

the mirror is its own inverse, so testing it cost nothing. the first rune, `ᛁ` at index 10, was the check: `p = 0`, so `j = 10`, and `k = 28 - 10 = 18`, which maps to `E`. the first five values came out `E T A G E`. the decoded stream still read backwards, so i reversed the token list. reversed, those five become `EGATE`, the tail of the message.

the counter had to run over runes only, across every line break, and never advance on spaces. let spaces move it, or reset it per line, and every later position is wrong and the output falls apart. "keep every symbol" and "every one in its place" were pointing at exactly that.

## 4. Exploitation / Solution

with the arithmetic settled, i wrote down the 29 runes and their latin values:

```text
ᚠᚢᚦᚩᚱᚳᚷᚹᚻᚾᛁᛂᛇᛈᛉᛋᛏᛒᛖᛗᛚᛝᛟᛞᚪᚫᚣᛡᛠ
F U TH O R C G W H N I J EO P X S T B E M L NG OE D A AE Y IO EA
```

the first five show how it plays out:

```text
p  rune  index i  j = (i-p) mod 29  k = 28-j  value
0  ᛁ     10       10                18        E
1  ᛈ     13       12                16        T
2  ᚷ      6        4                24        A
3  ᚫ     25       22                 6        G
4  ᛉ     14       10                18        E
```

the decoded values stay in ciphertext order, so the message is that list reversed. the opening `E T A G E` becomes the closing `E G A T E`, which matched the end of the plaintext. the inverse check solves `v = 28 - ((i - p) mod 29)` for `i`: `(i - p) = 28 - v (mod 29)`, so `i = (p + 28 - v) mod 29`.

here is the full decode and the forward check i ran:

```python
import subprocess

text = subprocess.check_output(
    ["pdftotext", "-layout", "runes.pdf", "-"], text=True
)
alphabet = list("ᚠᚢᚦᚩᚱᚳᚷᚹᚻᚾᛁᛂᛇᛈᛉᛋᛏᛒᛖᛗᛚᛝᛟᛞᚪᚫᚣᛡᛠ")
latin = "F U TH O R C G W H N I J EO P X S T B E M L NG OE D A AE Y IO EA".split()

runes = [c for c in text if c in alphabet]
decoded = [latin[28 - ((alphabet.index(c) - p) % 29)] for p, c in enumerate(runes)]
message = "".join(decoded[::-1])
print(message)

check = [alphabet[(28 - latin.index(t) + p) % 29] for p, t in enumerate(decoded)]
print(len(runes), check == runes)
```

the output came out as one long line. this is the exact decoded text:

```text
THUNDERSDRUMUTTERSINTONGUESNOMORTALEARMAYHOLDAGATEOFSTORMANDFLAMESTANDSWHERETHREEWINDSMEETANDONLYTHEBLINDSEEITSHINGECOUNTTHEBEATSBETWEENLIGHTNINGANDSILENCETHESEUENTHSHALLNAMEASEASONREUERSEDBENEATHTHEIRONCLOUDAMIRRORWAITSSAYNOTYOURNAMEFORTHEECHOANSWERSFIRSTFOLLOWTHEFALLINGNOTETHATNEUERLANDSPASTTHESHRINEWITHNODOORTOTHECOILWHERESCYANDEARTHTRADEBREATHTHERETHERIDDLEFOLDSINTOITSELFWHATISHEARDBUTNEUERSOUNDSWHATISFEAREDBUTNEUERWOUNDSRAIJINSWHISPERTURNSTHEWHEELFOLLOWTHEEIGHTFOLDPATHOFRESONANCEANDTHEFINALGATEOPENSONLYTOTHOSEWHOARRIUEWITHOUTARRIUINGTHEANSWERRESTSINTHEPAUSEBETWEENTWOTHUNDERCLAPSTHUNDERBEYONDTHEGATE
```

and the forward check printed:

```text
568 True
```

the odd spellings come from a rune set with no `V` or `K`: the text uses `U` for `V` (`SEUENTH`, `REUERSED`, `NEUER`, `ARRIUE`) and `C` for `K` (`SCY`). the message is a riddle that ends with its own answer. with word breaks added, the ending reads:

```text
THE ANSWER RESTS IN THE PAUSE BETWEEN TWO THUNDERCLAPS
THUNDER BEYOND THE GATE
```

so the last phrase is the secret message.

## 5. Flag

i took the final phrase, removed the spaces, and wrapped it in the challenge's flag format. re-encrypting all 568 decoded values back to the original rune stream printed `568 True`, so the decode checks out. my evidence does not include a scoreboard acceptance screenshot.

```text
RAIJIN{THUNDERBEYONDTHEGATE}
```

## 6. Lessons Learned

the expensive hill-climb taught me the main lesson: try the cheap, reversible layers before searching over unknowns. it could fit fragments because 29 shifts plus a substitution table gave it too much freedom. once position became the key, the whole thing was a progressive shift, an involution mirror, and a reversal, and each step could be checked against the rune stream. when a cipher is defined by simple arithmetic, a search over an unknown substitution is usually the wrong shape.

position scope was the second lesson. the counter had to skip spaces and keep running across line breaks. resetting per line or stepping on spaces changes every following shift. i checked a spaces-counted variant and a per-line reset; both broke the text immediately. i did not test a 1-based offset. if the global zero-based counter had failed, that is the remaining variant i would try.

the third detail was the transliteration. `U` for `V` and `C` for `K` are properties of the 29-rune set, not decode errors. check the alphabet before "fixing" the text.

## 7. References

- [`pdftotext` from poppler-utils](https://poppler.freedesktop.org/), used for the text layer
- [Python 3](https://www.python.org/), used for the decode and the forward check

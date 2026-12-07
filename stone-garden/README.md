# stone garden — crypto

Author / Team: niggæ  
Category: crypto  
Difficulty: [not shown]  
Points: 200  

---

## 1. Challenge Overview

every echo in the stone garden answers to exactly two voices, mirror images of one another, and only one still speaks the plain tongue of travelers. that line from the challenge description was the first thing that felt like a real hint. flavor text rarely promises a count of answers, and this one did. there would be more than one faithful answer.

stone garden was a crypto challenge from Raijin CTF 2026, 200 points, with kuroshiro named as author. the only download was [`chall.py`](chall.py). the rest of the description was a short story about an old wanderer pressing a rake into an endless bed of stone, and the two lines that mattered were:

> Within such a realm, every echo is said to answer to exactly two voices, mirror images of one another. Both are faithful to the echo, yet only one still speaks in the plain tongue of travelers.

> Find the voice that speaks plainly, and the message will reveal itself.

the docstring in `chall.py` made the task concrete:

```text
Recover f(x) over GF(STONE) such that

        f(x)^(2^EXP_LOG)  ==  g(x)   (mod h(x))

f has 16 coefficients; coefficient i is bytes [4i, 4i+4) of the
secret, big-endian, secret zero-padded to 64 bytes.   SHA-256(secret) = COMMIT.
Coefficient lists are ordered low -> high degree.
```

so the setup was a 256-bit prime `STONE`, a degree-16 modulus `RAKE` standing in for `h`, a residue `RESIDUE` for `g`, `EXP_LOG` at 20, and `COMMIT`, a SHA-256 digest. the full arrays are in `chall.py`. the job was to recover a 16-coefficient polynomial whose `2**20`-th power matches `RESIDUE` modulo `RAKE`, then decode those coefficients into the secret.

## 2. Initial Analysis

the map behind the echo was `f -> f^(2**20)`. if it were one-way, two faithful answers would be a strange hint, so the exponent probably had many preimages and the solve would be to identify the one with the right structure.

the description also called the garden boundary "perfect and indivisible, a boundary that no craft can break into smaller parts." that sounded like a dare, so i tested it.

i started with primality of `STONE` and factorization of `RAKE` over `GF(STONE)`. `chall.py` stores coefficients low to high and SymPy expects high to low, so i reversed the list before building the polynomial:

```python
import sympy as sp
from chall import STONE, RAKE, RESIDUE, EXP_LOG

x = sp.symbols("x")
h = sp.Poly(list(reversed(RAKE)), x, modulus=STONE)
print(sp.isprime(STONE))
print([(sp.degree(f), e) for f, e in sp.factor_list(h, modulus=STONE)[1]])
```

```text
True
[(2, 1), (3, 1), (4, 1), (7, 1)]
```

`STONE` was prime, but `RAKE` was not irreducible. it split into four factors of degrees 2, 3, 4, and 7. the "indivisible" boundary was a decoy, and the Chinese remainder theorem turned one problem into four smaller fields.

the next check was the coefficient order and the residue. for a factor of degree `d`, the field has `q = STONE**d` elements and a cyclic multiplicative group of order `q - 1`. an element `a` is an `E`-th power, `E = 2**EXP_LOG`, exactly when

```text
a ** ((q - 1) / gcd(E, q - 1)) == 1.
```

`E` divided `q - 1` in all four factors, so the test collapsed to `a ** ((q - 1) // E) == 1`. i reduced `RESIDUE` modulo each factor and ran it with the lists read low to high. all four passed:

```text
degree 2: v2(q-1)=33, E-th power=True
degree 3: v2(q-1)=32, E-th power=True
degree 4: v2(q-1)=34, E-th power=True
degree 7: v2(q-1)=32, E-th power=True
```

reading the same lists high to low failed in all four factors:

```text
high-to-low: all four E-th power checks False
```

it was cheap, and it confirmed the docstring's low-to-high ordering before i did any root work.

## 3. Methodology

with the modulus reducible, one obvious route was to solve in every factor and stitch the four answers back together with CRT. i skipped it.

each factor has `E = 2**20` roots, so a blind combination would be about `(2**20)**4 = 2**80` candidates. the "exactly two voices" hint had already suggested that most roots would be useless and that some cheaper filter should exist.

so i worked in the degree-7 factor only. call it `f`, and write `q = STONE**7`. the multiplicative group order is

```text
N = q - 1 = 2**32 * Q,   Q odd.
```

`E = 2**20` divides `N`, so a `2**20`-th root exists in this field.

there is a tempting shortcut here, and it does not work. the `E`-th power map on this field has a kernel of size `E`, so it is `E`-to-one and cannot be inverted by a single exponent.

for a root `a` whose order is divisible by 2, the congruence `E * t == 1 (mod ord(a))` has no solution because `gcd(E, ord(a)) > 1`. in this challenge `N / E = 2**12 * Q`, so the shared factor of two is real and has to be peeled off one square root at a time.

### extracting one root

for the arithmetic i treated the field as polynomials modulo `f`, with coefficients in `GF(STONE)`. in these snippets `p = STONE`, `f` is the degree-7 factor's coefficient list low to high, and `g` is `RESIDUE` reduced modulo `f`. a field multiplication was a 7 by 7 convolution followed by reduction by the monic degree-7 `f`:

```python
def gf_mul(a, b):
    prod = [0] * 13
    for i in range(7):
        for j in range(7):
            prod[i + j] = (prod[i + j] + a[i] * b[j]) % p
    for k in range(12, 6, -1):
        c = prod[k]
        for j in range(7):
            prod[k - 7 + j] = (prod[k - 7 + j] - c * f[j]) % p
    return prod[:7]
```

`gf_pow` is ordinary square and multiply. for square roots i used Tonelli-Shanks. write `N = Q * 2**S` with `Q` odd, here `S = 32`. pick a nonsquare `z` and set `c = z**Q`, which has order `2**S`.

start with `x = a**((Q + 1) // 2)` and `t = a**Q`. while `t != 1`, let `i` be the least positive integer with `t**(2**i) == 1`, set `b = c**(2**(m - i - 1))` where `m` is the current 2-exponent, and replace

```text
x <- x * b
t <- t * b**2
c <- b**2
m <- i
```

when `t` reaches 1, `x**2 = a`.

```python
one = [1, 0, 0, 0, 0, 0, 0]
c0 = gf_pow(z, Q)

def gf_sqrt(a):
    c = c0
    x = gf_pow(a, (Q + 1) // 2)
    t = gf_pow(a, Q)
    m = S
    while t != one:
        i = 1
        tt = gf_mul(t, t)
        while tt != one:
            tt = gf_mul(tt, tt)
            i += 1
        b = c
        for _ in range(m - i - 1):
            b = gf_mul(b, b)
        x = gf_mul(x, b)
        t = gf_mul(t, gf_mul(b, b))
        c = gf_mul(b, b)
        m = i
    return x
```

because `g` is a `2**20`-th power, it is a square. after one square root the result is a `2**19`-th power, which is again a square, and so on. twenty square roots therefore produce a root `a` with `a**(2**20) == g`. i checked that before trusting the scan:

```python
a = g
for _ in range(EXP_LOG):
    a = gf_sqrt(a)
assert gf_pow(a, E) == g
```

my first attempt at the repeated roots did not produce a root that passed `a**(2**20) == g`. the bug was the "nonsquare": i used `z = 2` without testing it, and `2` is actually a square in this field. `c = z**Q` then had order at most `2**31`, so Tonelli-Shanks stalled. the fix was to require `z**((q - 1) // 2) == -1`. the first nonsquare was `z = 5`.

once one root `a` is known, all `2**20` roots are `a * omega**i`. choose

```text
omega = z ** ((q - 1) // E).
```

because `z` is a nonsquare, `omega**(E / 2) = z**((q - 1) / 2) = -1`, so `omega` has order exactly `E`. the scan is then one field multiplication per candidate:

```python
y = a
for i in range(E):
    test(y)
    y = gf_mul(omega, y)
```

### filtering with a lattice

that left the packing. each coefficient was four bytes of a zero-padded secret, so every coefficient `m_j` had to be an integer with `0 <= m_j < 2**32`. the degree-7 root gave only seven coefficients modulo `f`, not the sixteen original coefficients. i used that size limit as a necessary condition.

let `m` be the column vector of the sixteen unknown coefficients. let `A` be the 7 by 16 matrix whose `k`-th column is the coefficient vector of `x**k mod f`, for `k = 0..15`. the first seven columns are the identity. if `y` is the coefficient vector of the root modulo `f`, then

```text
y == A m  (mod p).
```

build a 16 by 16 integer lattice from the seven rows of `A` and the nine rows `p * e_j` for `j = 7..15`, then LLL-reduce it. any row of the lattice has the form

```text
r = u^T A + p v^T,
```

where `v` is supported on the last nine coordinates.

because `A m == y (mod p)`, and the `p v` part vanishes mod `p`,

```text
r . m == u . y  (mod p).
```

the first seven entries of `r` are exactly `u`, so the test only needs `r[:7]` and the seven-coefficient root `y`.

each coordinate of `m` is at most `2**32 - 1`, so

```text
|r . m| <= (2**32 - 1) * sum(abs(r_j)) = B.
```

LLL makes the rows short enough that every `B` is below `p / 2`; on this challenge the largest bound was 179 bits while `p` is 256 bits. if `B < p / 2`, then the centered residue

```text
t = center((r[:7] . y) mod p)
```

equals the exact integer `r . m`. if `|t| > B`, the candidate cannot have come from sixteen 32-bit coefficients and can be rejected. the filter is necessary but not sufficient: a survivor still has to be solved exactly.

the code for the basis and the first-pass filter was:

```python
cols = []
cur = [1, 0, 0, 0, 0, 0, 0]
for k in range(16):
    cols.append(cur[:])
    nxt = [0] + cur
    c = nxt[7]
    for j in range(7):
        nxt[j] = (nxt[j] - c * f[j]) % p
    cur = nxt[:7]

A = [[cols[k][i] for k in range(16)] for i in range(7)]
basis = A + [[p if i == j else 0 for j in range(16)] for i in range(7, 16)]
R = [[int(v) for v in row] for row in sp.Matrix(basis).lll().tolist()]
rows = sorted(
    ((sum(abs(v) for v in r), (2**32 - 1) * sum(abs(v) for v in r), r) for r in R),
    key=lambda item: item[1],
)

def survives(y):
    for _, bound, r in rows:
        t = sum(r[j] * y[j] for j in range(7)) % p
        if t > p // 2:
            t -= p
        if abs(t) > bound:
            return False
    return True
```

the shortest row came first, so most candidates died on a single dot product. for one that passed every row, i computed the sixteen values `t`, solved `R m = t` over the rationals, and required every `m_j` to be an integer in `[0, 2**32 - 1]`. then i packed the coefficients as four-byte big-endian chunks, stripped the trailing zero padding, and compared SHA-256 with `COMMIT`.

## 4. Exploitation / Solution

the final scan printed this, with the intermediate scan lines omitted:

```text
nonsquare z 5
root extracted 4.0s, a^E==g: True
omega order E: True
bounds bits sorted [178, 178, 178, 178, 178, 178, 178, 178, 178, 178, 178, 178, 178, 179, 179, 179]
max bound < p/2 True
pass at 56878
pass at 581166
root 56878 integer coefficients True
root 56878 secret b'RAIJIN{lll_pruN3s_th3_2^20_r00ts_0v3r_CRT_f1elds}'
root 56878 sha256 matches True
root 581166 integer coefficients False
```

the bounds landed at 178 or 179 bits, comfortably below `p / 2`, so the centered dot product was exact whenever the candidate was valid. exactly two roots survived all sixteen checks. the offsets are not canonical: they depend on which `E`-th root the scan starts from. the earlier solve recorded the same two survivors at 219580 and 743868. the count is the meaningful part.

the first survivor had sixteen integer coefficients in range:

```text
[1380010314, 1229880172, 1819041648, 1920290355, 1935635560, 861876830,
 842030962, 808481907, 1597011507, 1918845778, 1415538225, 1701602419,
 2097152000, 0, 0, 0]
```

the polynomial built from those coefficients reproduced the full residue. because the list above is low to high and SymPy wants high to low, the check reversed it before building the polynomial:

```text
F^E == RESIDUE mod RAKE: True
```

the second survivor passed the necessary lattice bound, but its rational solution did not give sixteen integer coefficients in the required range, so it could not be the 32-bit packing. that matched the "two voices" description: two roots were faithful to the echo, but only one spoke in the plain tongue.

packing the coefficients big-endian produced the flag followed by fifteen zero bytes:

```python
blob = b"".join(c.to_bytes(4, "big") for c in coeffs)
secret = blob.rstrip(b"\x00")
print(len(blob), len(secret), secret)
```

```text
64 49 b'RAIJIN{lll_pruN3s_th3_2^20_r00ts_0v3r_CRT_f1elds}'
```

hashing the padded sixty-four-byte blob does not match the commitment. the docstring hashes the secret itself, before padding, so the correct value is the forty-nine-byte string:

```python
print(hashlib.sha256(secret).hexdigest())
print(hashlib.sha256(blob).hexdigest())
```

```text
f3fec6b660a8fd1e5518d8c4c8ef9bf01e6c04fb0dafa37a3aa3deef396a0e2d
613adbe5c166f3950ea5eaf5bf16798eb5b265dfca6b877526bc334c29de8734
```

## 5. Flag

before calling it done, i checked the flag end to end. rebuilding the polynomial from the coefficients and reducing it modulo the full `RAKE` gave back `RESIDUE`. packing the coefficients as four-byte big-endian chunks and stripping the fifteen trailing zero bytes gave the forty-nine-byte secret, and its SHA-256 matched `COMMIT` exactly: `f3fec6b660a8fd1e5518d8c4c8ef9bf01e6c04fb0dafa37a3aa3deef396a0e2d`.

```text
RAIJIN{lll_pruN3s_th3_2^20_r00ts_0v3r_CRT_f1elds}
```

## 6. Lessons Learned

the biggest lesson was to test the story's math claims. the boundary called indivisible was the whole challenge, and `RAKE` factored in seconds. degrees 2, 3, 4, and 7 fell out, and the polynomial congruence turned into four finite-field problems.

checking the coefficient order with a cheap invariant paid for itself. reading the lists low to high made `RESIDUE` an `E`-th power in all four factors; high to low failed in all four. that killed a whole class of wrong reductions before i extracted a single root.

a small constant is not automatically a nonsquare. `2` was a square in `GF(STONE**7)`, so `c = 2**Q` had order `2**31` instead of `2**32`, and Tonelli-Shanks looped with `i == m`. after that detour i tested `z**((q - 1) // 2) == -1` and verified `a**(2**20) == g` before scanning a million candidates.

the direct exponent shortcut is impossible when `gcd(E, N / E) > 1`. here the shared factor was `2**12`, so no single exponent can invert `x -> x**E`; the two-adic part has to come off with repeated square roots. seeing why the shortcut fails made the slower routine easier to trust.

the lattice bound is a filter, not a solver. two candidates passed the necessary condition, but only one had an integral coefficient vector in range. the exact rational solve and the commitment hash still had to close it. i did not test a full CRT enumeration across all four factors; it would have been about `2**80` candidates, and the degree-7 factor plus the 32-bit bound was enough.

one last trap: the scan index of a survivor says nothing about the challenge. changing the starting `E`-th root shifts every `a * omega**i` by a constant. i saw the same two survivors at 56878 and 581166 in one run; the earlier solve recorded 219580 and 743868 from a different starting root. do not hard-code the offset.

## 7. References

- [SymPy](https://www.sympy.org/)
- [Lenstra-Lenstra-Lovasz lattice basis reduction](https://en.wikipedia.org/wiki/Lenstra%E2%80%93Lenstra%E2%80%93Lov%C3%A1sz_lattice_basis_reduction_algorithm)
- [Tonelli-Shanks algorithm](https://en.wikipedia.org/wiki/Tonelli%E2%80%93Shanks_algorithm)

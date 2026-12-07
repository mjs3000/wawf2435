# sealed by thunder — crypto

Author / Team: niggæ  
Category: crypto  
Difficulty: [not shown]  
Points: 300  

---

## 1. Challenge Overview

the orbital habitat ARK-7 was steered by the RAIJIN Grid, and the flag sat behind a seal that only opened to the combined thunder-marks of every attested Raiju unit. the description spends most of its words on the BLS12-381 aggregate:

> The orbital habitat ARK-7 is steered by the RAIJIN Grid, and its deepest secrets sit behind a seal that only opens to the combined thunder-marks of every attested Raiju unit. Our engineers built this on BLS12-381 using the same aggregate-signature scheme that secures Ethereum validators, forging such an aggregate is mathematically out of reach. Each unit earns its mark through a zero-knowledge attestation ritual: you commit your bolt before the Grid rolls its dice, and the dice are honest, every random draw comes straight from NIST-standardized P-256 elliptic curve points. Four units already hold their marks; you may summon your own or enlist outsiders. The seal has never broken. Not even the Oni came close.

the `>> 32` in `storm()` is what actually got me in. the grid was leaking the top 224 bits of a sequence of P-256 points, and the attestation branch was drawn from that same sequence. i did not see it at first, because the BLS layer looked like the whole problem.

the code in [chall.py](chall.py) starts four attested units, and `break_seal` returns the flag only if `bls.FastAggregateVerify` accepts one aggregate signature over `b'break_seal'` for every attested public key. i pushed on that layer first, which was a waste. the BLS keys and the storm `charge` are all drawn from a 255-bit range, so there was no small quantity to attack. the truncation in `storm()` was the only place where the challenge handed me a feasible search space.

## 2. Initial Analysis

`storm()` starts with a secret charge and a random P-256 point, then walks the P-256 base point `G` and yields both coordinates shifted right by 32:

```python
charge = randbelow(curve_order)
G = ECC.EccPoint(Gx, Gy, curve='p256')
beast = ECC.generate(curve='p256').pointQ
W0 = G * charge + beast
Wn = W0
while True:
    Wn += G
    yield Wn.x >> 32
    yield Wn.y >> 32
```

every `unit_id` is exactly that shifted value, so each id hands me 224 bits of a coordinate with only the low 32 missing. the `beast` point hides the charge, but not the sequence: each later point is just the previous point plus `G`. starting a session summons the four starting units, and that consumes `W1.x`, `W1.y`, `W2.x`, and `W2.y`. my own `summon` takes `W3.x`. the `summon` reply also returns the BLS secret key for the new unit, which is already attested, and that is enough to call `muster`. `muster` checks a signature over `b'muster'` and hands back the roster.

five ids and five public keys came back: the four originals plus mine. `muster` does not touch the storm. `enlist` does. it eats `W3.y` and returns an unattested rogue unit, and from there the ritual starts at `W4.x` with one yield per round.

the loop wants a commitment first, then it draws the branch bit:

```python
for _ in range(64):
    C_hex = io.input('Offer a random bolt x and send me C = x * G1 (hex): ')
    C = decompress_G1(G1Compressed(int(C_hex, 16)))

    if next(self.storm) & 1:
        x = int(io.input('Reveal x (hex): '), 16)
        if normalize(multiply(G1, x)) != normalize(C):
            return {'error': 'Attestation failed!'}
    else:
        sk_x = int(io.input('Reveal (sk + x) (hex): '), 16)
        if normalize(add(multiply(G1, sk_x), neg(Pk))) != normalize(C):
            return {'error': 'Attestation failed!'}
```

`next(self.storm)` is a value shaped like `coordinate >> 32`, so its low bit is bit 32 of that coordinate. one `W1` is enough to know every later point through `Wn = W1 + (n - 1)G`, and with it every branch bit. the server collects `C` before it draws, but the draw is deterministic once the stream is leaked, so i could pick `C` knowing which branch was coming.

the seal had the same kind of generosity:

```python
agg_pk = [r.pk for r in self.raijus if r.attested]
if bls.FastAggregateVerify(agg_pk, b'break_seal', agg_sig):
    return {'msg': 'The seal is broken! The storm reveals its secrets!', 'flag': FLAG}
```

`FastAggregateVerify` adds all attested public keys and checks one signature against the total. no proof of possession, and `enlist` lets me append any key after seeing the roster. that is a rogue-key setup.

## 3. Methodology

### recovering W1

the roster supplied the top halves, so write `x = A + X` and `y = B + Y`, with `A = xh << 32`, `B = yh << 32`, and `0 <= X, Y < 2^32`. dropping those into the P-256 equation leaves a bivariate polynomial modulo the field prime `p`:

```text
(B + Y)^2 = (A + X)^3 + a(A + X) + b  (mod p)
```

expand it and the low bits sit in a friendlier shape:

```text
Y^2 + 2B Y - X^3 - 3A X^2 - (3A^2 + a)X + C0 = 0  (mod p)
C0 = B^2 - A^3 - aA - b  (mod p)
```

the actual roster produced these constants:

```text
A  = 0x2bce11708b6c93879f7fa20b5c15f220f3b8f90c3cf90eec1ec55ba500000000
B  = 0xfcf72ef34a80d1937bf4e3552525bd82e4bb1df32e5cfee6913e5e3000000000
C0 = 0x5c31669d4c5734629633e87520af67141b0d03ee9af6efbeb2f7adb2ea211518
```

now the small part: `X, Y < 2^32`, so `XY < 2^64`. for bivariate Coppersmith i used bounds `U = V = 2^32` and the scaled coefficient bound

```text
W = max |f_ij| U^i V^j
```

after the coefficients were reduced modulo `p` into a symmetric range, the `X^2` term was the largest scaled one; its reduced coefficient has 255 bits, which puts `W` just under `2^319`. with `d = 3` the condition is `XY < W^(2/(3d)) = W^(2/9)`, and `W^(2/9)` is about `2^70.9`. that leaves `2^64 < 2^70.9`, roughly 6.9 bits of margin, and enough for Howgrave-Graham: a short enough LLL row evaluates to zero at the root over the integers, not just modulo `p`.

the lattice was the usual set of shift polynomials `x^i y^j f(x,y)^k p^(m-k)` for `0 <= k <= m` and `0 <= i, j < 3`, with a small `m = 1`, variables scaled by `2^32`, and plain LLL:

```python
shifts = []
for k in range(m + 1):
    base = p ** (m - k) * f ** k
    for i in range(3):
        for j in range(3):
            shifts.append(base * x**i * y**j)
# scale the variables by 2^32, build the coefficient matrix, run LLL
```

`m = 1` gave 18 shift polynomials and 24 monomials. two independent short rows produced `g1` and `g2`, both vanishing at the root over the integers. the resultant with respect to `y` was a quartic in `x` with one integer root in range, and putting that root back into `g1` left a quadratic in `y` whose small root was the other half:

```text
X = 0x9e9e6b68
Y = 0xe09f7488
```

that put `W1` here:

```text
x = 0x2bce11708b6c93879f7fa20b5c15f220f3b8f90c3cf90eec1ec55ba59e9e6b68
y = 0xfcf72ef34a80d1937bf4e3552525bd82e4bb1df32e5cfee6913e5e30e09f7488
```

a direct curve check plus the recovered low bits confirmed it:

```python
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
a = p - 3
b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
x = 0x2bce11708b6c93879f7fa20b5c15f220f3b8f90c3cf90eec1ec55ba59e9e6b68
y = 0xfcf72ef34a80d1937bf4e3552525bd82e4bb1df32e5cfee6913e5e30e09f7488
print((y*y - (x*x*x + a*x + b)) % p == 0)
print(hex(x & 0xffffffff), hex(y & 0xffffffff))
```

```text
True
0x9e9e6b68 0xe09f7488
```

the sequence check was the one that convinced me. `Wn = W1 + (n - 1)G` reproduced the high halves of all five observed ids, `W1.x`, `W1.y`, `W2.x`, `W2.y`, and `W3.x`. every later yield now had an exact position, including all 64 attestation bits.

### the attestation branch

the branch bit is the low bit of `next(self.storm)`, which is bit 32 of the next P-256 coordinate. after `W1` fell, the whole sequence was known, so the bit was known before `C` went out. for the `W1` above, `W4.x >> 32` is even and `W4.y >> 32` is odd, so the first two rounds wanted the `sk + x` branch and then the `x` branch.

on the odd branch, pick a random `x`, send `C = x * G1`, and reveal `x` later. on the even branch, pick a random `t` to stand in for `sk + x`, send `C = t * G1 - Pk`, and reveal `t`. since `Pk = sk * G1`, that is `C = (t - sk) * G1`, so the check passes without me knowing `sk`. the proof assumes the verifier's bit is unpredictable when the commitment is sent. it was not.

the order still looks sound on paper because the server gets `C` before it calls `next(self.storm)`. but the draw is a deterministic coordinate of a stream whose high bits were public, so the order buys nothing.

### the rogue key

`FastAggregateVerify` checks one signature against the sum of every attested public key. call the sum of the five honest keys `S` (four originals plus mine). i picked a random scalar `k` and enlisted

```text
R = k * G1 - S
```

once `R` was attested, the aggregate became `S + R = k * G1`. the verification is the pairing check

```text
e(sig, G1) = e(H(b'break_seal'), PK_agg)
```

with `PK_agg = k * G1` and `sig = k * H(b'break_seal')`, both sides match. none of the original secret keys were needed, and neither was the secret behind `R`.

## 4. Exploitation / Solution

the commands went in this order:

```text
{"cmd": "summon"}
{"cmd": "muster", "unit_id": "<summoned unit_id>", "sig": "<bls.Sign(sk, b'muster').hex()>"}
{"cmd": "enlist", "pk": "<48-byte compressed R hex>"}
{"cmd": "attest", "unit_id": "<enlisted unit_id>"}
{"cmd": "break_seal", "sig": "<bls.Sign(k, b'break_seal').hex()>"}
```

`summon` gave back `sk`, `unit_id`, and `pk`. i used `sk` only to sign the `muster` request. after that the roster listed five public keys and ids. the first two ids pinned the high halves of `W1`, the next two confirmed `W2 = W1 + G`, and the fifth confirmed `W3.x`.

for the rogue key i summed the five attested keys and rolled a random `k`:

```python
from secrets import randbelow
from py_ecc.bls.g2_primitives import G1_to_pubkey, pubkey_to_G1
from py_ecc.optimized_bls12_381.optimized_curve import G1, Z1, add, curve_order, multiply, neg

sum_pks = Z1
for pk_hex in roster_pks:
    sum_pks = add(sum_pks, pubkey_to_G1(bytes.fromhex(pk_hex)))

k = randbelow(curve_order)
R = add(multiply(G1, k), neg(sum_pks))
enlist_pk = G1_to_pubkey(R).hex()
```

`enlist` ate `W3.y` and handed back the id for the rogue unit. the next yield was `W4.x`, so the predicted stream started at `W1 + G + G`, with `G` being the P-256 base point from `storm()`:

```python
W1 = ECC.EccPoint(
    0x2bce11708b6c93879f7fa20b5c15f220f3b8f90c3cf90eec1ec55ba59e9e6b68,
    0xfcf72ef34a80d1937bf4e3552525bd82e4bb1df32e5cfee6913e5e30e09f7488,
    curve='p256',
)

def predicted_storm(W):
    while True:
        W = W + G
        yield W.x >> 32
        yield W.y >> 32

stream = predicted_storm(W1 + G + G)
```

the generator adds `G` before its first yield, so starting at `W3` makes `W4.x` the first value. that matched the server once the summon and enlist were done. then i could fake all 64 proofs without the rogue secret:

```python
from py_ecc.bls.point_compression import compress_G1

for _ in range(64):
    bit = next(stream) & 1
    if bit:
        x = randbelow(curve_order)
        C = multiply(G1, x)
        reveal = x
    else:
        t = randbelow(curve_order)
        C = add(multiply(G1, t), neg(R))
        reveal = t
    send(hex(compress_G1(C))[2:])
    send(hex(reveal)[2:])
```

on the odd branch the server checks `C = x * G1`. on the even branch it checks `C = (sk + x) * G1 - Pk`, with `t` standing in for `sk + x`. everything it sees satisfies the equation, so it has no way to notice that i do not know the discrete log of `R`. after 64 rounds:

```text
[+] attest result raw {"msg": "Raiju attested"}
```

the aggregate was `k * G1` by then, so the final signature was just `bls.Sign(k, b'break_seal')`. `break_seal` accepted it and sent back the seal-broken message with the flag in the `flag` field.

stream sync was the trap. the four startup summons, my `summon`, and my `enlist` all advance the stream. `muster` does not. get one yield off and all 64 branch bits are wrong, so every round fails. i counted the four startup yields, then `W3.x` from my summon, then `W3.y` from the enlist, and started the attestation stream at `W4.x`.

## 5. Flag

`break_seal` returned the flag once the rogue key was attested. the response followed the success branch in `chall.py`, and i copied the `flag` field straight out:

```text
RAIJIN{02b38e7d-69aa-40bd-82d4-b984c198c48a}
```

## 6. Lessons Learned

next time i see any `>>` on a curve coordinate, i will go at it first. a truncated coordinate is not a dead end, it is a small-root problem. the two missing 32-bit chunks here gave `XY = 2^64`, well below the bivariate Coppersmith threshold `W^(2/9) ~ 2^70.9`. a tighter margin would have meant raising the lattice parameter `m`.

the branch bit was supposed to stay secret until the draw, which is why the commitment came first. it was drawn from the same stream as public values, so it was never secret. i knew it before picking `C`, which let me take the branch that did not need the secret key.

`FastAggregateVerify` without proof of possession is still unsafe when the attacker can add a key after seeing the others. `R = kG1 - S` canceled the honest keys exactly, and the aggregate turned into `kG1`.

the secret `charge` stayed out of reach, and i never attacked the individual BLS keys. both are 255-bit secrets with no small-root structure, so i did not push those alternatives. the first `W1` candidate matched all five observed ids, so a second root or a bigger lattice was unnecessary.

## 7. References

- [py_ecc](https://github.com/ethereum/py_ecc)
- [pycryptodome ECC](https://www.pycryptodome.org/src/public_key/ecc)
- [Coppersmith's method](https://en.wikipedia.org/wiki/Coppersmith_method)
- [bivariate Coppersmith bound](https://www.klwu.co/maths-in-crypto/lattice-1/)
- [LLL lattice basis reduction](https://en.wikipedia.org/wiki/Lenstra%E2%80%93Lenstra%E2%80%93Lov%C3%A1sz_lattice_basis_reduction_algorithm)

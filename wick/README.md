# wick — mobile

Author / Team: niggæ  
Category: mobile  
Difficulty: [not shown]  
Points: 200  

---

## 1. Challenge Overview

`assets/wick.bin` and `assets/flag.enc` were sitting next to each other inside [Wick.apk](Wick.apk). one was a checker, the other was the encrypted flag, and the app wanted exactly 24 characters. the poster said "It will not catch for a stranger." and told me to read what the candle reads. so the plan was to recover the vow from the checker, then use it to decrypt the flag.

![wick challenge poster](Wick_poster.png)

## 2. Initial Analysis

i opened the APK as a zip first. only a few entries mattered:

```text
classes.dex           7788
assets/wick.bin       2534
assets/flag.enc         64
META-INF/SHAKEIT.RSA  1182
```

`classes.dex` holds the app, `wick.bin` looked like the checker, `flag.enc` was the ciphertext, and `META-INF/SHAKEIT.RSA` was the v1 signature block. i decompiled the APK with JADX:

```bash
python3 -m zipfile -e Wick.apk apk
jadx -d jadx --no-res Wick.apk
```

the `Light the wick` button led to `MainActivity.light`, which called `Wick.light`. that method did all the work:

```java
byte[] bytes = str.getBytes("UTF-8");
if (bytes.length != 24 || !VmCore.check(VmCore.rc4(sealKey(context), asset(context, "wick.bin")), bytes)) {
    return null;
}
byte[] bArrAsset = asset(context, "flag.enc");
byte[] bArrDigest = MessageDigest.getInstance("SHA-256").digest(bytes);
Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
cipher.init(2, new SecretKeySpec(bArrDigest, "AES"), new IvParameterSpec(bArrAsset, 0, 16));
return new String(cipher.doFinal(bArrAsset, 16, bArrAsset.length - 16), "UTF-8");
```

the checker gets the 24-byte vow and the RC4-decrypted `wick.bin`. if it returns true, the app hashes the same 24 bytes with SHA-256 and uses the 32-byte digest as an AES-256 key. the first 16 bytes of `flag.enc` are the CBC IV and the rest is ciphertext. so the checker is the gate, and the same vow also derives the AES key.

the `check` routine ends with a branchless equality test:

```java
int i11 = 0;
for (int i12 = 0; i12 < 24; i12++) {
    i11 |= iArr[i12] ^ (bArr[i + i12] & 255);
}
if (i11 == 0) {
    return true;
}
```

once the instruction loop finishes, `i` points at the trailing 24 bytes, so `bArr[i + i12]` is the expected value for state byte `i12`. the bitwise OR of `state[i] ^ expected[i]` is zero only when every byte matches, so this is a full 24-byte equality check without an early exit.

`sealKey` had the other useful line:

```java
byte[] bArr = new byte[16];
System.arraycopy(MessageDigest.getInstance("SHA-256").digest(
    context.getPackageManager().getPackageInfo(context.getPackageName(), 64)
        .signatures[0].toByteArray()), 0, bArr, 0, 16);
```

the RC4 key is the first 16 bytes of `SHA-256(certificate DER)`, so the key material was sitting inside the APK all along. that turned the asset into a local problem.

## 3. Methodology

from inside the extracted `apk/` directory, i pulled the signer certificate out of `META-INF/SHAKEIT.RSA` and hashed its DER bytes:

```bash
openssl pkcs7 -inform DER -in META-INF/SHAKEIT.RSA -print_certs -out cert.pem
openssl x509 -in cert.pem -outform DER -out cert.der
sha256sum cert.der
```

```text
d116958b2d227403ef002e53a868e97df7dc54728a2f3c9cd8bda9b0a3200a69  cert.der
```

the certificate subject was `O=Raijin CTF, CN=Raijin CTF`. SHA-256 gives 32 bytes; `sealKey` copies the first 16 into the RC4 key, so the key is `d116958b2d227403ef002e53a868e97d`.

`wick.bin` is ciphertext, so the header does not exist until after RC4. RC4 initializes `S = [0, 1, ..., 255]`, then for `i = 0..255` computes

```text
j = (j + S[i] + K[i mod 16]) mod 256
swap(S[i], S[j])
```

and for each output byte computes

```text
i = (i + 1) mod 256
j = (j + S[i]) mod 256
swap(S[i], S[j])
out = in xor S[(S[i] + S[j]) mod 256]
```

encryption and decryption are the same XOR stream, so applying the routine to `wick.bin` with the certificate key recovers the program: `(plaintext xor keystream) xor keystream = plaintext`.

i took a wrong turn early by reading the count straight from the raw asset. the first two bytes are `97 41`, which as a little-endian count is `0x4197 = 16791`; the length check would then demand `16791 * 4 + 26 = 67190` bytes, nowhere near the actual 2534. after RC4 the first two bytes are `73 02`, or `0x0273 = 627`, and `627 * 4 + 26 = 2534` matches the file exactly.

the layout is:

```text
offset 0     2 bytes   instruction count, little-endian: 627
offset 2  2508 bytes   627 instructions, 4 bytes each
offset 2510  24 bytes   expected final state
```

i decrypted and parsed it in Python:

```python
import hashlib, struct

def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xff
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for b in data:
        i = (i + 1) & 0xff
        j = (j + s[i]) & 0xff
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 0xff])
    return bytes(out)

key = hashlib.sha256(open("cert.der", "rb").read()).digest()[:16]
blob = rc4(key, open("assets/wick.bin", "rb").read())
count = struct.unpack("<H", blob[:2])[0]
prog = blob[2:2 + count * 4]
want = blob[2 + count * 4:]
print(count, len(want), want.hex())
```

```text
627 24 013949ce3e9300a7f0f90d543b0c6b71f43ceaedfb74300e
```

each instruction is an opcode byte, a destination index, an operand byte, and an unused byte. `VmMap.OP` is a 256-entry table, but only seven raw opcodes map to real operations:

```text
raw opcode  operation       effect on state s
223         xor immediate   s[d] ^= k
176         add immediate   s[d] = (s[d] + k) & 0xff
191         rotate left     r = k & 7; s[d] = ((s[d] >> (8 - r)) | (s[d] << r)) & 0xff
 18         multiply        s[d] = (s[d] * k) & 0xff
141         add register    s[d] = (s[d] + s[k]) & 0xff
 45         xor register    s[d] ^= s[k]
 76         swap            swap(s[d], s[k])
other       no-op           no change
```

for the three register operations, `k` is a state index and the checker rejects it if it is 24 or larger. everything else falls through the Java switch and does nothing. one of those no-op opcodes, `101` (`0x65`), shows up 97 times, so the silent default is part of the format.

the checker is really just a function from a 24-byte state to a 24-byte state, and every instruction turned out to be a bijection. register operations always used a source index different from the destination, and every multiplier was odd. xor and add are translations, rotate and swap are permutations, and multiplication by an odd constant is a permutation modulo 256. so the trailing 24 bytes are the target state, and the vow is the unique preimage of those bytes under the instruction sequence.

## 4. Exploitation / Solution

the expected state is:

```text
01 39 49 ce 3e 93 00 a7 f0 f9 0d 54 3b 0c 6b 71 f4 3c ea ed fb 74 30 0e
```

i ran the program backward. for each operation, the inverse is:

- xor immediate: `y = x ^ k`, so `x = y ^ k`.
- add immediate: `y = (x + k) mod 256`, so `x = (y - k) mod 256`.
- rotate left: `y = ((x << r) | (x >> (8 - r))) mod 256`, so `x = ((y >> r) | (y << (8 - r))) mod 256`.
- multiply: `y = (x * k) mod 256`. since `k` is odd, `gcd(k, 256) = 1`, so `k` has an inverse `k^-1` modulo 256 and `x = (y * k^-1) mod 256`.
- add register: `y = (x + s[k]) mod 256`, so `x = (y - s[k]) mod 256`.
- xor register: `y = x ^ s[k]`, so `x = y ^ s[k]`.
- swap: applying the same swap restores the original values.

add and multiply were the two steps that needed actual arithmetic. instruction 625 (zero-based index 624) is the add-register at bytes `8d 03 15 00`: destination 3, register 21. when the backward pass reached it, state byte 3 was 206 and byte 21 was 116, which put the previous value of byte 3 at `(206 - 116) mod 256 = 90`.

instruction 489 multiplies byte 21 by 3. on the backward pass that byte was 69, and `3 * 171 = 513 = 2 * 256 + 1`, so `171` is the inverse of 3 modulo 256. the previous value was `69 * 171 mod 256 = 23` because `69 * 171 = 11799` and `11799 - 46 * 256 = 23`. all 40 multiplier operands in the file are odd, so every multiply step has an inverse.

the rest of the backward pass is the same formulas in reverse order:

```python
OP = {223: 0, 176: 1, 191: 2, 18: 3, 141: 4, 45: 5, 76: 6}

state = list(want)
for i in range(count - 1, -1, -1):
    opcode, dst, operand, _ = prog[i * 4:i * 4 + 4]
    move = OP.get(opcode)
    if move is None:
        continue
    if move == 0:
        state[dst] ^= operand
    elif move == 1:
        state[dst] = (state[dst] - operand) & 0xff
    elif move == 2:
        r = operand & 7
        if r:
            state[dst] = ((state[dst] << (8 - r)) | (state[dst] >> r)) & 0xff
    elif move == 3:
        state[dst] = (state[dst] * pow(operand, -1, 256)) & 0xff
    elif move == 4:
        state[dst] = (state[dst] - state[operand]) & 0xff
    elif move == 5:
        state[dst] ^= state[operand]
    elif move == 6:
        state[dst], state[operand] = state[operand], state[dst]

vow = bytes(state)
print(vow.decode())
```

```text
frost_reed_cinder_4x1fon
```

the forward map is a composition of bijections, so this preimage is unique. i ran the same 627 instructions forward from the vow and got exactly the 24 expected bytes.

with the vow in hand, the flag was a straight AES job. the app uses `SHA-256(vow)` as the AES-256 key and the first 16 bytes of `flag.enc` as the CBC IV. the raw file is the IV followed by the ciphertext:

```bash
KEY=$(python3 -c "import hashlib; print(hashlib.sha256(b'frost_reed_cinder_4x1fon').hexdigest())")
IV=$(python3 -c "print(open('assets/flag.enc','rb').read()[:16].hex())")
echo "$KEY"
echo "$IV"
tail -c +17 assets/flag.enc > flag.ct
openssl enc -d -aes-256-cbc -K "$KEY" -iv "$IV" -in flag.ct
```

```text
cd3e0a7b282538e49732d841dbda7166a850599c2fb769e1fb8d9820fcfd73b1
deb1516c0d90042f6e3dc9978ca17101
RAIJIN{w1ck_l1t_und3r_th3_st0rm_d85d8e72}
```

the 32-byte digest is the AES-256 key exactly. in CBC mode the decryption is `P_i = D_K(C_i) xor C_{i-1}`, with `C_0` set to the IV, so passing the first 16 bytes as the IV and starting the ciphertext at offset 16 is correct. `flag.enc` is 64 bytes: 16 bytes of IV and 48 bytes of ciphertext. the flag is 41 bytes, so PKCS5 pads it to 48 with seven `0x07` bytes. decrypting without padding removal shows the tail:

```bash
openssl enc -d -aes-256-cbc -nopad -K "$KEY" -iv "$IV" -in flag.ct | tail -c 16 | od -An -tx1
```

```text
 64 38 35 64 38 65 37 32 7d 07 07 07 07 07 07 07
```

that is the last nine flag bytes `d85d8e72}` followed by seven padding bytes. the app's `PKCS5Padding` removes them in `doFinal`, and the displayed string is the flag.

typing the recovered vow into the app and tapping `Light the wick` showed the same flag.

![wick app showing the accepted vow and flag](wick-success.png)

## 5. Flag

the local AES-CBC decryption printed the flag, and the app displayed the same value, so there was nothing left to guess.

```text
RAIJIN{w1ck_l1t_und3r_th3_st0rm_d85d8e72}
```

## 6. Lessons Learned

i should have looked at the signing certificate sooner. `sealKey` was not hiding anything; it was reading `signatures[0]` straight from the APK. once the certificate hash gave up the RC4 key, `wick.bin` turned into a small bytecode file.

instruction numbering cost me time too. i talked about 1-based positions while the code used 0-based indices, so both labels are worth keeping straight: instruction 625 is index 624, and byte 3 means `state[3]`. parsing before decrypting was the other trap; the raw first two bytes gave a count of 16791 and an impossible length of 67190.

the no-op opcode is easy to skip over as well. `101` shows up 97 times, and the Java switch has no default case, so a solver that rejects unknown opcodes will fail. treating them as no-ops matches the checker.

the backward pass only works because the forward map is a composition of bijections. an even multiplier would kill that, since multiply would stop being invertible modulo 256 and the backward pass would have to branch or brute-force. the same caveat applies to register operations: if the destination and source index are the same, add-register would double the byte and xor-register would zero it, so neither would be invertible. this file avoids both cases, and i did not test either counterexample because neither occurs here. i also did not need Frida or an APK patch; the static path was enough. the checks i used were a forward run and the app's display.

## 7. References

- [JADX](https://github.com/skylot/jadx)
- [Android PackageManager](https://developer.android.com/reference/android/content/pm/PackageManager)
- [OpenSSL enc](https://docs.openssl.org/master/man1/openssl-enc/)

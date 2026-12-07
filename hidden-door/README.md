# hidden door — mobile

Author / Team: niggæ  
Category: mobile  
Difficulty: [not shown]  
Points: 200  

---

## 1. Challenge Overview

the handout was [HiddenDoor.apk](HiddenDoor.apk) and a live instance. the poster said "It has no handle. Keepers do not use the front door." and the challenge text added "The way in was never on the screen." fine, so the entrance was not on the screen. i still wanted whatever the door was keeping.

![hidden door challenge poster](HiddenDoor_poster.png)

## 2. Initial Analysis

the instance root only returned `The door has no handle.`, which was accurate and useless. the app was chattier. `MainActivity` wrote `pub/readme.txt` with "The front door has no handle. Keepers do not use the front door.", and that was a hint worth chasing.

so i pulled the APK apart with `jadx` and read `AndroidManifest.xml` for `com.raijin.hiddendoor`. the exported components read like a map: `KeeperActivity` with a `raijin://keeper` view intent, `KnockReceiver` listening for `com.raijin.hiddendoor.KNOCK`, and an exported `DoorFiles` provider at `com.raijin.hiddendoor.files`.

the setup screen asks for the instance address and offers **Introduce this phone**. behind it, `MainActivity` creates a random 4-byte `iid` and a random 32-byte `secret`, then posts both to `/api/register`. once the call returned, the status line said `The door knows you now. But it has no handle.`

`KeeperActivity` is the keeper route, and its checks explain the protocol. it checks that `door_open` is true and that a `token` string extra equals `Door.token(secret)`, then calls `GET /api/challenge?iid=...` and `POST /api/open`. the manifest advertises a `raijin://keeper` view intent, but the activity reads the token from a `token` string extra, so the extra has to be supplied separately.

`KnockReceiver` is what sets `door_open`, and its state machine is small:

```text
knocks  incoming n  required k       next state
0       1           knock(s, 1)      knocks=1, door_open=false
1       2           knock(s, 2)      knocks=2, door_open=false
2       3           knock(s, 3)      knocks=3, door_open=true
any     wrong n/k   or over 20 s     knocks=0, door_open=false
```

the first knock has no time limit (`knocks == 0`), and each later knock must arrive within 20,000 ms of the previous `knock_ts`. a failure resets the counter and clears `door_open`.

`DoorFiles` was another exported surface. its code stripped a leading `/`, removed `../` with a single `String.replace`, and resolved the rest under `files/pub`. the file it was built around was the same `pub/readme.txt` hint, so i kept following the keeper flow.

## 3. Methodology

`Door.java` held most of the signing logic. four hex strings had been XORed with 90 (`0x5a`), and because xor is its own inverse, the same operation decoded them:

```text
0x31 ^ 0x5a = 0x6b  'k'
0x34 ^ 0x5a = 0x6e  'n'
0x35 ^ 0x5a = 0x6f  'o'
0x39 ^ 0x5a = 0x63  'c'
0x31 ^ 0x5a = 0x6b  'k'
```

so `3134353931` is `knock`. the other constants decoded to `HmacSHA256`, `:open:`, and `keeper-token`. the whole loop was `chr(int(h[i:i+2], 16) ^ 0x5a)` over each byte pair.

`mac(secret, message, n)` was HMAC-SHA256 keyed by the hex-decoded `secret`. the construction is `H((K' xor opad) || H((K' xor ipad) || m))`, where the 32-byte key is zero-padded to the 64-byte SHA-256 block and `ipad`/`opad` are the standard 0x36/0x5c pad bytes. the digest is 32 bytes, printed as 64 lowercase hex characters, and the app kept the first `n`:

```text
mac(s, m, n) = hex(HMAC-SHA256(bytes.fromhex(s), m))[:n]
```

each hex character is 4 bits, so the truncation choices are 32 bits for a knock (`8` chars), 48 bits for the chain and token (`12` chars), and 64 bits for the response (`16` chars). everything else was built on that helper:

```text
knock(s, n) = mac(s, "knock" + n, 8)
chain(s)    = mac(s, knock(s,1) + knock(s,2) + knock(s,3), 12)
token(s)    = mac(s, "keeper-token", 12)
resp(s, c)  = mac(s, c + ":open:" + token(s) + ":" + chain(s), 16)
```

the three knocks were not separate secrets. they folded into a 24-character message (`8 + 8 + 8`) that produced the 12-character `chain`. the `token` was a fixed 12-character HMAC of `keeper-token`. for the observed challenge `940fc02ac5b131c7`, the `resp` message was 47 characters long:

```text
940fc02ac5b131c7:open:<12-char token>:<12-char chain>
  16 chars        6    12 chars      1   12 chars
```

that construction binds the server's challenge `c` to the current knock state (`chain`) and the keeper identity (`token`). with the `secret` from registration, the server could rebuild `token` and `chain`, compute the same HMAC, and compare the first 16 hex characters against `resp`. the local `door_open` flag and the 20-second window were only the phone's gate. the server only cared about the HMAC.

## 4. Exploitation / Solution

the client barely needed to be clever. i wrote a small script that registered an `iid` and `secret`, fetched a challenge, and opened the door, with the signing helpers ported straight from `Door.java`:

```python
import hashlib, hmac, json, os, sys, urllib.request

BASE = sys.argv[1].rstrip("/")

def d(h):
    return "".join(chr(int(h[i:i+2], 16) ^ 0x5a) for i in range(0, len(h), 2))

ALG   = d("12373b3909121b686f6c")
KNOCK = d("3134353931")
OPEN  = d("60352a3f3460")
TOKEN = d("313f3f2a3f28772e35313f34")
print("Decoded:", ALG, KNOCK, OPEN, TOKEN)

def mac(secret, msg, n):
    return hmac.new(bytes.fromhex(secret), msg.encode(), hashlib.sha256).hexdigest()[:n]

def knock(s, n): return mac(s, KNOCK + str(n), 8)
def chain(s):    return mac(s, knock(s, 1) + knock(s, 2) + knock(s, 3), 12)
def token(s):    return mac(s, TOKEN, 12)
def resp(s, c):  return mac(s, c + OPEN + token(s) + ":" + chain(s), 16)

def post(path, body):
    req = urllib.request.Request(BASE + path, json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return r.status, r.read().decode()

iid = os.urandom(4).hex()
secret = os.urandom(32).hex()

print("register:", *post("/api/register", {"iid": iid, "secret": secret}))

with urllib.request.urlopen(BASE + "/api/challenge?iid=" + iid) as r:
    chall = json.loads(r.read())
print("challenge:", chall)

print("open:", *post("/api/open", {
    "iid": iid, "c": chall["c"], "resp": resp(secret, chall["c"])
}))
```

`ALG` was only a decode check; the HMAC call is fixed to SHA-256. that left three requests:

```text
POST /api/register  {"iid":"<8 hex>","secret":"<64 hex>"}
GET  /api/challenge?iid=<8 hex>
POST /api/open      {"iid":"<8 hex>","c":"940fc02ac5b131c7","resp":"<16 hex>"}
```

i pointed it at the instance base url:

```text
python3 solve.py http://host:port
```

the saved run printed the decoded constants first, then the three responses:

```text
Decoded: HmacSHA256 knock :open: keeper-token
register: 200 {"message":"The door knows you now.","ok":true}

challenge: {'c': '940fc02ac5b131c7', 'ok': True}
open: 200 {"flag":"RAIJIN{41b3fc7f-175c-4b49-a13d-9cd64910ae9b}","message":"The door opens.","ok":true}
```

`/api/register` stored my `iid` and `secret`. `/api/challenge?iid=...` handed back the challenge `c` (`940fc02ac5b131c7` in that run). i posted `iid`, `c`, and the 16-character `resp`. the server rebuilt the token and chain from the stored secret, checked the 64-bit response prefix, and sent back the flag.

## 5. Flag

the live `/api/open` response gave up the flag. the saved evidence is that response, not a scoreboard submission, so i am not claiming scoreboard acceptance.

```text
RAIJIN{41b3fc7f-175c-4b49-a13d-9cd64910ae9b}
```

## 6. Lessons Learned

the manifest was the useful map. `KeeperActivity` showed the endpoints, `KnockReceiver` showed the three-knock state machine, and `pub/readme.txt` kept repeating that the front screen was not the way in. next time i would read the manifest before poking at the root url.

the xor with `0x5a` was easy to spot once the four constants sat next to each other in `Door.java`. the bigger lesson was that the keeper check was reproducible entirely from the APK. the secret is created on the phone and registered with the server, so a script can play the phone. the server's 16-hex-character check is a 64-bit prefix of the HMAC, but the real weakness was the secret: it came from the client and was registered, so a script could choose its own. the local `door_open` flag and the 20-second window do not protect the server endpoint.

i tested the direct HTTP route. i did not test driving the phone UI with `adb` broadcasts and the `token` extra, and the 20-second window makes that route fussier. i also did not test the exported `DoorFiles` provider. it was a file-reading surface, but the HTTP route already returned the flag.

## 7. References

- [JADX](https://github.com/skylot/jadx)
- [Android BroadcastReceiver](https://developer.android.com/reference/android/content/BroadcastReceiver)
- [Android ContentProvider](https://developer.android.com/reference/android/content/ContentProvider)
- [Python hmac](https://docs.python.org/3/library/hmac.html)

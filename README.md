# Padding Oracle Attack: Exploiting AES-CBC Error Responses

A hands-on implementation and analysis of the **Padding Oracle Attack**
against AES-CBC. It shows that a cryptographically strong cipher can be
completely broken by a one-bit implementation leak — no key recovery,
no math shortcut, just careful abuse of an error message.

## Files

| File                    | Role                                                              |
|-------------------------|--------------------------------------------------------------------|
| `crypto_utils.py`       | Shared AES-CBC + PKCS7 encrypt/decrypt helpers                     |
| `vulnerable_server.py`  | Flask server that leaks padding validity via distinct responses   |
| `oracle_attack.py`      | The attack: recovers plaintext byte-by-byte, no key needed         |
| `patched_server.py`     | Countermeasure: identical response + constant-time, no leak        |
| `test_patch.py`         | Re-runs the same attack against the patched server to prove it fails |

## 1. Background: AES-CBC decryption

For ciphertext blocks `C_1, C_2, ... C_n` with IV `C_0`:

```
P_i = D_k(C_i) XOR C_{i-1}
```

`D_k` is AES decryption under the secret key `k`. After decrypting, the
server strips **PKCS7 padding**: the last byte `b` of the plaintext says
"the last `b` bytes are all equal to `b`" (e.g. `... 05 05 05 05 05`).
If that isn't true, the padding is invalid and decryption should fail.

## 2. The vulnerability

`vulnerable_server.py` exposes `POST /decrypt`. It decrypts whatever
ciphertext it's given and tells the caller, via a **different HTTP
status/body**, whether PKCS7 padding was valid:

- Valid padding → `200 {"status": "ok"}`
- Invalid padding → `400 {"status": "bad_padding"}`

It never returns the plaintext. That single yes/no bit turns out to be
enough.

## 3. The attack

For a target ciphertext block `C_i`, the attacker forges a fake previous
block `C'_{i-1}` and asks the oracle whether `D_k(C_i) XOR C'_{i-1}` has
valid padding. Working from the **last byte backwards**:

1. Try all 256 values for the forged last byte, looking for a padding
   value of `0x01` to come out valid.
2. The guess that works reveals `intermediate_byte = guess XOR 0x01`
   (`intermediate_byte` is `D_k(C_i)` at that position — a value the
   attacker never had access to before).
3. Once a byte is known, the attacker can force padding `0x02`, `0x03`,
   ... for the remaining positions, moving one byte at a time toward
   the front of the block.
4. `plaintext_byte = intermediate_byte XOR C_{i-1}[pos]` (the **real**
   previous block, not the forged one) gives the actual plaintext byte.

Repeating this per block recovers the full plaintext — `256 × 16 = 4096`
oracle queries worst case per block, with zero knowledge of the AES
key. `oracle_attack.py` implements exactly this, including the standard
false-positive guard for the last byte (where `02 02` can masquerade as
`01`).

### Running it

```bash
# terminal 1
python3 vulnerable_server.py

# terminal 2
python3 oracle_attack.py
```

Output (confirmed working in this project):

```
RECOVERED PLAINTEXT (attacker never had the key):
The flag is: CTF{p4dd1ng_0r4cl3_pwn3d}
```

The attacker's HTTP client never saw the key or the plaintext directly
from the server — every byte was reconstructed purely from 200-vs-400
responses.

## 4. The fix

`patched_server.py` still decrypts internally (a real service needs to
know whether processing succeeded), but it **throws away that result**
before building the HTTP response:

- Every request — valid padding, invalid padding, garbage hex, wrong
  length — gets the exact same status code and JSON body:
  `202 {"status": "received"}`.
- Response timing is padded to a fixed floor (`MIN_RESPONSE_TIME`) so a
  timing side-channel can't reopen the same hole in place of the status
  code.

Re-running the identical attack logic against this server
(`test_patch.py`) fails immediately — there is no longer any
attacker-observable signal to brute-force against:

```
Valid ciphertext    -> status=202
Tampered ciphertext -> status=202, body={'status': 'received'}
Attack FAILED as expected: Oracle attack failed at byte position 15
```

### A note on "real" production fixes

Making the error message generic is the textbook fix for this
assignment, but the more robust real-world answer is to stop doing
"decrypt-then-check-padding" on attacker-controlled ciphertext at all:

- Use an **authenticated** mode like **AES-GCM**, or
- **Encrypt-then-MAC** (HMAC over the ciphertext, verified *before* any
  decryption is attempted).

Either way, a tampered ciphertext is rejected at the authentication
step, before AES-CBC decryption (and therefore padding checking) ever
runs — closing the oracle structurally instead of just hiding its
output.

## 5. Takeaway

AES itself was never attacked here. The break came entirely from an
`implementation detail` — a distinguishable error response — layered
on top of a textbook-correct cipher. This is the recurring lesson of
padding oracle attacks (and the real-world incidents they're named
after, e.g. against ASP.NET and various TLS/SSL implementations): crypto
is only as strong as the code paths around it.

# Padding Oracle Attack: Exploiting AES-CBC Error Responses

## 1. Introduction

Strong encryption does not guarantee a secure system. **AES** is
cryptographically unbroken — yet a server using it correctly for
encryption can still leak its entire data stream to an attacker who
never learns the key, if it reveals even one bit of information about
*why* a decryption failed. This project builds, exploits, and then
patches exactly that scenario: the classic **Padding Oracle Attack**
against **AES-CBC** with PKCS7 padding.

The project is built around three independent roles communicating over
real TCP sockets, simulating a small network:

| Role | File | Behavior |
|---|---|---|
| **Server** | `server.py` | Multi-threaded; accepts any number of clients; validates PKCS7 padding and leaks the result |
| **Client** | `client.py` | An ordinary, honest client — encrypts and sends a message, has no idea it's being watched |
| **Attacker** | `attacker.py` | Passively sniffs the wire via a simulated network tap, then automatically exploits the leak |
| **Patched server** | `secure_server.py` | Drop-in replacement for `server.py` that closes the leak entirely |

## 2. How it works

### The vulnerability
`server.py` decrypts every submitted ciphertext and checks its PKCS7
padding, then responds with a **different status** depending on the
result (`ok` vs `bad_padding`). It also mirrors every real client's
ciphertext onto a network tap port (`TAP_PORT`) — standing in for a
mirrored switch port, a compromised hub, or any MITM vantage point that
lets an attacker see traffic without being an endpoint.

### The attack
`attacker.py` attaches to the tap and waits silently. The instant it
sees a client's ciphertext go by, it automatically opens its own
connection to the server and runs the full **byte-by-byte padding
oracle attack**:

For AES-CBC, `P_i = D_k(C_i) XOR C_{i-1}`. By forging a fake previous
block and brute-forcing one byte at a time (256 guesses per byte,
exploiting the server's "valid padding?" answer), the attacker recovers
`D_k(C_i)` for every block — without ever touching the key `k` — which
is enough to reconstruct the complete plaintext.

> **Important distinction:** this attack never recovers the AES key.
> Every oracle answer only ever reveals `D_k(block) XOR (a value the
> attacker chose)`, mathematically never `k` itself. What it does give
> the attacker is the *complete plaintext* of any intercepted message —
> and the power to forge new valid ciphertexts without the key — which
> in practice is just as damaging.

### The fix
`secure_server.py` keeps the same protocol and the same network-tap
exposure (the attacker can still sniff every byte of traffic), but
**closes the oracle**: every request gets the exact same response,
regardless of whether padding was valid, invalid, or the input was
garbage — with timing floored so elapsed time can't leak the answer
either.

## 3. Running it

Install the one dependency first:

```bash
pip install -r requirements.txt
```

Each command below runs in its own terminal.

```bash
# Terminal 1 — start the vulnerable server
python3 server.py

# Terminal 2 — start the attacker (sniffs + auto-exploits)
python3 attacker.py

# Terminal 3, 4, 5... — run as many clients as you want, any time
python3 client.py
python3 client.py alice "Transfer 500 dollars to account 7788"
python3 client.py bob "My password is SuperSecret123"
```

Every client run is picked up by the server as an independent thread,
and every one is automatically intercepted and decrypted live by the
attacker — no manual steps, no re-running anything.

To see the fix in action, swap `server.py` for `secure_server.py` and
repeat — `attacker.py` and `client.py` need no changes at all.

## 4. Result

**Against the vulnerable server** — confirmed working in this project:

```
[attacker] *** intercepted traffic from 'alice' (64 bytes) ***
[attacker] SUCCESS in 0.3s and 4096 queries max/block — the AES key was never needed.
[attacker]   plaintext : 'Transfer 500 dollars to account 7788'

[attacker] *** intercepted traffic from 'bob' (48 bytes) ***
[attacker] SUCCESS in 0.1s — the AES key was never needed.
[attacker]   plaintext : 'My password is SuperSecret123'
```

**Against the patched server** — same client, same sniffing, attack fails:

```
[attacker] *** intercepted traffic from 'alice' (64 bytes) ***
[attacker] attack failed: oracle attack failed at byte position 15
```

The attacker still sees every byte of ciphertext cross the wire in both
cases. The only thing that changed is whether the server's *response*
leaks anything about it — proving the vulnerability was never in AES,
but in one implementation detail around it.

## 5. Real-world note

Hiding the error message, as `secure_server.py` does, is the standard
teaching fix. The more robust production answer is to stop doing
"decrypt-then-check-padding" on attacker-controlled ciphertext at all —
use an **authenticated mode (AES-GCM)** or **encrypt-then-MAC**, so a
tampered ciphertext is rejected during authentication, *before*
AES-CBC decryption (and therefore padding checking) ever runs. That
closes the oracle structurally instead of just hiding its output.

## 6. Conclusion

AES itself was never attacked. The entire break came from a single
observable bit — "was the padding valid?" — layered on top of a
textbook-correct cipher. This is the recurring lesson behind real-world
padding oracle incidents (ASP.NET, several TLS/SSL stacks, and more):
cryptographic strength is only as good as the code paths surrounding it.

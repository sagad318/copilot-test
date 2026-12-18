ر# Padding Oracle Attack: Exploiting AES-CBC Error Responses

## 1. Introduction

Strong encryption does not guarantee a secure system. **AES** is cryptographically unbroken — yet a server using it correctly for encryption can still leak its entire data stream to an attacker who never learns the key, if it reveals even one bit of information about *why* a decryption failed. This project builds, exploits, and then patches exactly that scenario: the classic **Padding Oracle Attack** against **AES-CBC** with PKCS7 padding.

The project is built around independent roles communicating over real TCP sockets, simulating a small network:

| Role / Component | File | Behavior |
|---|---|---|
| **Server** | `server.py` | Multi-threaded TCP server; accepts multiple clients simultaneously, validates PKCS7 padding, and leaks the result (`ok` vs `bad_padding`) |
| **Client** | `client.py` | An ordinary, honest client — encrypts and sends a message using the shared key, unaware it is being monitored |
| **Attacker** | `attacker.py` | Passively sniffs the wire via a simulated network tap (`TAP_PORT`), then automatically exploits the server's oracle leak |
| **Attack Core** | `attack_core.py` | Pure padding-oracle decryption algorithm (byte-by-byte recovery with false-positive guard), decoupled from networking |
| **Crypto Utils** | `crypto_utils.py` | Shared AES-128-CBC + PKCS7 encryption/decryption and out-of-band key management (never accessed by the attacker) |
| **Patched Server** | `secure_server.py` | Drop-in replacement for `server.py` that closes the oracle completely via uniform responses and timing floors |

---

## 2. How It Works

### The Vulnerability
`server.py` decrypts every submitted ciphertext and checks its PKCS7 padding, then responds with a **different status** depending on the result (`ok` vs `bad_padding`). It also mirrors every real client's ciphertext onto a network tap port (`TAP_PORT`, port `9001`) — standing in for a mirrored switch port, a compromised hub, or any MITM vantage point that lets an attacker observe encrypted traffic on the wire without requiring root privileges or external sniffing tools.

### The Attack
`attacker.py` attaches to the tap and waits silently. The instant it sees a client's ciphertext go by, it automatically opens its own connection to the server (`CLIENT_PORT`, port `9000`) and runs the full **byte-by-byte padding oracle attack** via `attack_core.py`:

For AES-CBC decryption:

$$P_i = D_k(C_i) \oplus C_{i-1}$$

By forging a fake previous block $C'_{i-1}$ and brute-forcing one byte at a time from right to left (up to 256 guesses per byte, exploiting the server's "valid padding?" answer), the attacker recovers the intermediate state $D_k(C_i)$ for every block — without ever touching the key $k$ — and XORs it with the real $C_{i-1}$ to reconstruct the complete plaintext.

> **Important Distinction:** This attack never recovers the AES key. Every oracle answer only reveals $D_k(C_i) \oplus C'_{i-1}$, mathematically never $k$ itself. What it does give the attacker is the *complete plaintext* of any intercepted message — and the power to forge new valid ciphertexts without the key — which in practice is a full break of confidentiality.

### The Fix
`secure_server.py` keeps the exact same protocol and the same network-tap exposure (the attacker can still sniff every byte of ciphertext), but **closes the oracle**: every request receives the exact same response (`{"status": "received"}`), regardless of whether padding was valid, invalid, or malformed — with a timing floor (`0.01s`) so elapsed response time cannot be used as a timing side-channel either.

---

## 3. Running the Project (Linux / Ubuntu / Kali)

Install the single required dependency first:

```bash
pip install -r requirements.txt
```

*(If your Linux distribution blocks global `pip` installs, use a virtual environment: `python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt`)*

### Scenario A: Exploiting the Vulnerable Server
Run each command in a separate terminal window:

```bash
# Terminal 1 — Start the vulnerable server
python3 server.py

# Terminal 2 — Start the attacker (sniffs + auto-exploits)
python3 attacker.py

# Terminal 3, 4, 5... — Run as many clients as you want
python3 client.py
python3 client.py alice "Transfer 500 dollars to account 7788"
python3 client.py bob "My password is SuperSecret123"
```

Every client connection is handled in its own server thread, and every message is automatically intercepted and decrypted live by the attacker.

### Scenario B: Testing the Patched Server
Stop `server.py` (`Ctrl + C`), start `secure_server.py` instead, restart `attacker.py`, and run `client.py` again:

```bash
# Terminal 1 — Start the patched server
python3 secure_server.py

# Terminal 2 — Restart the attacker
python3 attacker.py

# Terminal 3 — Send a client message
python3 client.py alice "Transfer 500 dollars to account 7788"
```

---

## 4. Results

**Against the vulnerable server (`server.py`):**

```text
[attacker] *** intercepted traffic from 'alice' (64 bytes) ***
[attacker] SUCCESS in 0.3s and 4096 queries max/block — the AES key was never needed.
[attacker]   client    : alice
[attacker]   plaintext : 'Transfer 500 dollars to account 7788'

[attacker] *** intercepted traffic from 'bob' (48 bytes) ***
[attacker] SUCCESS in 0.1s and 4096 queries max/block — the AES key was never needed.
[attacker]   client    : bob
[attacker]   plaintext : 'My password is SuperSecret123'
```

**Against the patched server (`secure_server.py`):**

```text
[attacker] *** intercepted traffic from 'alice' (64 bytes) ***
[attacker] attack failed: oracle attack failed at byte position 15
```

In both cases, the attacker intercepts the exact same ciphertext over the wire. The only difference is whether the server's response leaks padding validity — proving the vulnerability was never in AES, but in the error-handling logic surrounding it.

---

## 5. Real-World Remediation

Hiding error messages and normalizing timing, as `secure_server.py` does, is the standard educational fix. In production systems, the robust architectural solution is to avoid unauthenticated CBC decryption altogether and use **Authenticated Encryption (AEAD)** such as **AES-GCM**, or **Encrypt-then-MAC (EtM)**. With AEAD/EtM, any tampered ciphertext is rejected during integrity verification *before* decryption and padding validation ever occur.

---

## 6. Conclusion

AES itself was never broken. The entire compromise came from a single observable bit — *"was the padding valid?"* — layered on top of a mathematically sound cipher. This mirrors real-world padding oracle incidents (e.g., ASP.NET, TLS/SSL implementations): cryptographic security depends as much on implementation and error handling as on the underlying algorithm.

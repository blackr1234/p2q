# Encryption flow

## 1. Input and validation (app.js)

The master password, service name, user ID and service password are trimmed, then validated against the length and character rules.

---

## 2. Padding

The service password is converted to ASCII bytes and padded with `0x00` up to `50` bytes. Every password then produces the same ciphertext length, so the encrypted string never reveals the password length. Because validation only allows printable ASCII, a `0x00` byte can never be part of a real password, so the padding can be stripped unambiguously after decryption.

---

## 3. Build the associated data (utils.js)

The AAD is: version (`1` byte), service name length (`1` byte), service name bytes, user ID length (`1` byte), user ID bytes. It isn't encrypted or stored in the payload. It is only authenticated, so changing the service name or user ID later makes decryption fail.

---

## 4. Generate random values (crypto.js)

A random `16`-byte salt and a random `12`-byte IV come from `crypto.getRandomValues`. Both are new for every encryption.

---

## 5. Derive the key

`PBKDF2-HMAC-SHA-512` runs `600,000` iterations on the master password and salt to produce a `256`-bit AES key. The master password is never stored or transmitted.

---

## 6. Encrypt

`AES-256-GCM` encrypts the `50` padded bytes using the key, the IV and the AAD. Web Crypto returns `50` bytes of ciphertext with the `16`-byte GCM tag appended, so `66` bytes in total.

---

## 7. Assemble the payload

The payload is version (`1`) + salt (`16`) + IV (`12`) + ciphertext and tag (`66`), which makes `95` bytes. The version byte lets future parameter changes coexist with old QR codes.

---

## 8. Base64URL encode

The `95` bytes are encoded as Base64URL with no padding, giving exactly `127` characters, and that string is the `v` value. It is then checked to be exactly `127` characters from the Base64URL alphabet.

---

## 9. Build the URL (utils.js)

- `JSON.stringify({sn, uid, v})` produces compact JSON.
- `btoa()` Base64-encodes the JSON.
- `encodeURIComponent()` percent-encodes the result.
- The final URL is `<base URL>#d=<result>`. The base URL depends on the environment: GitHub Pages, localhost or `file://`.

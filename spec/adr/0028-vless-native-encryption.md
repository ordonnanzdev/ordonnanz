# ADR 0028 — Native VLESS Encryption

An outbound may select `mlkem768x25519plus.native.1rtt.<public-key>`.
The key is unpadded base64url and encodes either a 32-byte X25519 public key
or an 1184-byte ML-KEM-768 encapsulation key. The server counterpart uses
`mlkem768x25519plus.native.0s.<secret>` with a 32-byte X25519 secret or a
64-byte ML-KEM-768 seed. This decision covers one relay key and a full
handshake. Early data, resumption, custom padding schedules, chained relay
keys and the obfuscation modes are outside this scope. Legacy `none` stays
valid. The wire description was checked against the pinned reference
`919d0ae`, particularly `proxy/vless/encryption/{client,server,common}.go`
and `infra/conf/vless.go`.

1. The client sends a random 16-byte context and one relay share, either
   32 bytes of ephemeral X25519 public key or 1088 bytes of ML-KEM-768
   ciphertext. Their exchange yields the 32-byte static-key handshake secret.
2. BLAKE3 derive-key with the exact binary context and handshake secret
   yields a 32-byte AEAD key. The client uses AES-256-GCM. The acceptor
   authenticates the first field with AES-256-GCM or ChaCha20-Poly1305.
   Each implicit nonce increments as a 96-bit big-endian counter, starting
   at one. With empty AAD, the client encrypts a 2-byte big-endian
   ciphertext length, its ML-KEM-768 and X25519 ephemeral public keys
   (1184 + 32 bytes), a 2-byte padding ciphertext length and the padding.
3. The server seals its 1088-byte ephemeral ML-KEM-768 ciphertext and
   32-byte ephemeral X25519 public share under the handshake key with the
   reserved all-ones nonce. Both sides concatenate the ephemeral ML-KEM
   secret, ephemeral X25519 secret and static-key handshake secret in that
   order. With those 96 bytes as material, BLAKE3 derive-key uses the exact
   plaintext client share as its upload context and the exact plaintext
   server share as its download context.
4. The server uses download nonces one through three to encrypt a 16-byte
   ticket, a two-byte padding ciphertext length and the padding. Its ticket
   lifetime is zero and the client discards tickets. Both directions verify
   complete padding before exposing the stream. Length fields are authenticated
   before allocating and the maximum padding ciphertext is 65535 bytes.
5. Application records use the header `17 03 03` and a two-byte big-endian
   ciphertext size (17 through 16640 inclusive). The complete five-byte
   header is AAD. Upload records begin at nonce one and download records
   at nonce four. The local writer chunks into at most 8192 plaintext bytes.
   Malformed framing, EOF within a record, tag mismatch, invalid public
   keys, noncontributory X25519 and nonce exhaustion terminate the stream.

This encryption is inside any configured TLS or HTTP stream. The entire
inner handshake must succeed before the VLESS request is sent. A profile
with required hybrid key exchange can use this inner layer on its own.
When outer TLS also exists, the profile continues to require a hybrid group
there. Vision remains gated separately.

The library acceptor owns replay state per credential and records each verified
static handshake context before sealing its reply. It refuses duplicate
contexts and stops accepting after the bounded replay store fills. The caller
must share this state across uses of the same key and provision a fresh key
when replacing the acceptor. This codec is available to server integrations
through the protocol crate. The managed server listener remains the existing
Trojan listener.

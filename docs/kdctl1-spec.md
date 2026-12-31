# KariDNS Control Channel Protocol, version 1 (KDCTL/1): specification and threat model

This document defines KDCTL/1, the remote control protocol of KariDNS, and the processes that speak it. The protocol library is `src/ctl/`: wire formats, key schedule, handshake, enrollment, rotation, sessions, streams, RPC and bulk transfer, without a process or a socket. `karidns-ctrl` and `karidns-ctrl-tx` are in `src/ctrld/`; their manual is [karidns-ctrl.md](karidns-ctrl.md). The connection between `karidns-ctrl` and the DNS process (KCW1) is section 14.7. Bulk transfer has no type of object yet: every request for one is refused.

The byte layouts, the transcript, the key schedule, the state machines and the limits are normative. Appendix B lists the points where the text leaves room and says what `src/ctl/` does; appendix A holds the constants. Sections 17, 19 and 20 of the design draft are not part of this document. The other sections keep their numbers, because the source code and the tests cite them.

Times and CPU shares are guidance, not requirements. They were measured on one core of a 3.4 GHz x86-64 machine (2013) with FreeBSD 15.1 and OpenSSL 3.5.6, or calculated from such measurements ("the reference machine" below). Names in parentheses such as `ecp_oct.c` are the source files of OpenSSL 3.5 or FreeBSD 15.1 in which a behaviour was read.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 / RFC 8174.

## 0. Four facts to know first

1. **Packet 1 is 6 datagrams.** ML-KEM-1024 key + P-384 share + parameters + ML-DSA-87 signature is 6,324 bytes; padded to 6,816 it fills exactly six 1,200-byte datagrams.
2. **A UDP reply cannot be sent from inside `cap_enter()`.** A send with a destination address fails with `ECAPMODE` in capability mode, whatever rights the descriptor has (`sys/kern/uipc_syscalls.c`). A small **egress helper** therefore runs outside capability mode, under its own UID and in an empty `chroot` (section 14.2).
3. **A cheap keyed check stands in front of the signature without any PSK.** Every handshake datagram carries a 16-byte tag keyed from the two *public* keys that both sides already store. It costs one HMAC (about 5 us) against 322 us for a verification. It stops forged datagrams, not copies of genuine ones. The security of the protocol does not depend on it (section 6.6).
4. **The classical curve does not matter for unauthenticated DoS.** The ECC step runs only after the signature has verified.
## 1. Introduction

### 1.1 Purpose

KDCTL/1 lets an authorized peer (a WebAdmin host, or later another KariDNS server) manage a KariDNS server over UDP. To anyone else the port is silent: zero bytes come back.

It carries two things:
- **Control RPC**: status, reload, notify and the like, versioned and length-prefixed.
- **Bulk transfer**: reliable, flow-controlled, congestion-controlled objects with content hashes. The wire format is fixed here; object types and operations are added later without a change of the protocol.

### 1.2 Requirements

| # | Requirement |
|---|---|
| R1 | Zero bytes to anything unauthenticated, malformed, unknown, expired, revoked or replayed, also after a restart |
| R2 | ML-KEM-1024 + classical ECC key exchange; ML-DSA-87 authentication from packet 1; no long-term PSK; no negotiation down |
| R3 | Rights per peer; a compromised peer is limited by them; some commands never remote |
| R4 | Bulk data: windows, selective acknowledgement, congestion control, hashes |
| R5 | Outside the Backend; DNS answers are not affected by anything that arrives on this port |
| R6 | Works on FreeBSD 14.x and 15.x; fails closed if PQ is missing; DNS keeps running |

### 1.3 Not in scope

Online configuration editing, DNSSEC keys, NAT traversal, multicast, 0-RTT data, session resumption, anonymity of the peers' IP addresses, hiding that a silent port exists (section 16.4).

### 1.4 Relation to other mechanisms

| Mechanism | Stays for |
|---|---|
| `karictl` over the local Unix socket (HMAC challenge) | local operation, including everything that is local-only |
| TSIG / XoT | transfers to and from other vendors' servers |
| PostgreSQL reload requests | database-backed servers |

### 1.5 Terms

- **Initiator (I)**: sends packet 1. For the control RPC this is `karidns-ctrl call`.
- **Responder (R)**: `karidns-ctrl serve`.
- **Packet 1 / HS1**: the first handshake *message*, sent as six datagrams. **HS2**: the answer. **EN1 / EN2**: the enrollment pair.
- **Peer**: an enrolled counterpart: a name, one or two public keys, rights. A peer is PENDING (enrolled key not yet approved by root, no rights) or ACTIVE. Separately, a *key* of an ACTIVE peer is ACTIVE or, during a rotation, PENDING.
- **Locator**: 16 random bytes that name a pair (peer key, own key). Not derived from a key. A peer has at most two (10.2).
- **Fingerprint** of a key: `T16(H(pk))`, shown as 32 hexadecimal digits in 8 groups of 4.
- **Silent drop**: discard, count, send nothing, change no state unless this document says so.

## 2. Overview

```
Initiator                                                       Responder
knows pk_R, sk_I, locator                          knows pk_I, sk_R, locator, last_ts

HS1  6 x 1200 B  ------------------------------------------------>
     ek_I (ML-KEM-1024), x_I (P-384), params, SIG_I, padding
                                                    cheap checks, tag, reassembly,
                                                    ML-DSA-87 verify, encapsulate,
                                                    PERSIST last_ts, then answer
     <------------------------------------------------  HS2  5 x 1200 + 724 B
     ct, x_R, AEAD{ params, SIG_R }
verify; session keys

DATA (first packet confirms the keys) --------------------------->  session confirmed
     <---------------------------------------------------------->  DATA both ways
```

- One round trip. Both sides sign. Both sides contribute fresh ephemeral keys, so recorded traffic stays secret if signing keys leak later.
- Static keys are ML-DSA-87 only. There is no static KEM key, so a stolen signing key cannot decrypt anything.
- This is a signed-ephemeral exchange with identities bound by both signatures (the SIGMA family), not a pattern with static KEM keys such as PQNoise IK. A second, independent implementation of the key schedule in Perl computes the test vectors (section 18.3).

## 3. Algorithms and encoding

### 3.1 Suite 0x01 (the only suite)

| Function | Algorithm | Reference | Bytes |
|---|---|---|---|
| Signature | ML-DSA-87, pure, hedged, with context string | FIPS 204 §5.2, §5.3, §3.4 | pk 2592, sig 4627, seed 32 |
| PQ key exchange | ML-KEM-1024 | FIPS 203 §7 | ek 1568, ct 1568, ss 32, seed 64 |
| Classical key exchange | ECDH on **P-384**, uncompressed points | SP 800-56A Rev. 3 §5.7.1.2, SP 800-186, SEC 1 §2.3.3 | share 97, secret 48 |
| Hash | SHA-384 | FIPS 180-4 | 48 |
| KDF | HKDF-SHA-384 | RFC 5869 | - |
| AEAD | AES-256-GCM, 96-bit nonce, 128-bit tag | SP 800-38D | key 32 |
| Datagram tag | HMAC-SHA-384 truncated to 16 bytes | RFC 2104 | 16 |

There is no list of offers and no choice. A receiver that does not support (version, suite) drops silently. A future suite gets a new number. Version and suite are covered by both signatures, and an endpoint uses only what its configuration for that peer allows, so there is nothing to downgrade.

HashML-DSA MUST NOT be used. "Pure ML-DSA" here signs a 48-byte transcript hash as its message M.

SHA-384 gives 192-bit collision resistance and P-384 a classical strength of about 192 bits, so the construction as a whole is not claimed to reach category 5, although ML-KEM-1024 and ML-DSA-87 do.

### 3.2 Encoding

- Integers are unsigned and big-endian. No C struct is ever sent.
- `a || b` is concatenation. Every hashed structure below has fixed-length fields in a fixed order, so no two inputs encode the same way.
- Reserved bytes are sent as zero. A receiver MUST drop a message with a non-zero reserved byte.
- `H(x)` = SHA-384(x). `T16(x)` = the first 16 bytes of x, `T3(x)` the first 3.
- `Extract(salt, ikm)` and `Expand(prk, info, L)` are RFC 5869 §2.2 and §2.3.
- `KL(secret, label, ctx, L)` = `Expand(secret, u16(L) || u8(len(l)) || l || u8(len(ctx)) || ctx, L)` with `l = "kdctl1 " || label`. This is the shape of HKDF-Expand-Label in RFC 8446 §7.1 with another prefix.

### 3.3 Protocol names

```
PROTO_H = "KariDNS-CTRL/1 HS ML-KEM-1024+P-384 ML-DSA-87 AES-256-GCM SHA-384"
PROTO_E = "KariDNS-CTRL/1 EN ML-KEM-1024+P-384 ML-DSA-87 AES-256-GCM SHA-384"
```

ML-DSA context strings (at most 255 bytes, FIPS 204 Algorithm 2), one per use, so that no signature is valid in another place:
`KDCTL-v1 HS1`, `KDCTL-v1 HS2`, `KDCTL-v1 EN1`, `KDCTL-v1 EN2`, `KDCTL-v1 ROT-OLD`, `KDCTL-v1 ROT-NEW`.

### 3.4 P-384 shares: encoding and validation

These rules apply to x_I in HS1 and EN1 and to x_R in HS2 and EN2. All are MUST.

1. Before a share is given to OpenSSL, the code checks `len == 97 && buf[0] == 0x04`. **The length alone is not enough:** OpenSSL 3.5 also accepts the 97-byte hybrid forms `0x06` and `0x07` (`ecp_oct.c`).
2. Compressed points (49 bytes, `0x02` / `0x03`) and the point at infinity (one byte `0x00`) are not used. The fixed length and the first byte exclude both.
3. Both coordinates below p and the point on the curve: checked by the OpenSSL import (an off-curve point is refused). A failure is a silent drop at the responder and `hs2_bad` at the initiator (rule 9).
4. The peer key is set with `EVP_PKEY_derive_set_peer()`, which validates it by default (`exchange.c`). `EVP_PKEY_derive_set_peer_ex(..., 0)` is forbidden, and the lint test looks for it.
5. The group is the constant `P-384`. It is never taken from received data. The cofactor is 1, so no further subgroup check is needed.
6. The derivation is plain ECDH without a KDF. The buffer is 48 bytes, and the code checks that the returned length **is 48**: OpenSSL shortens the secret to a smaller buffer without an error (`ecdh_exch.c`).
7. A share is rejected when the derivation call fails. (X25519's all-zero check has no counterpart here: the shared point of two valid keys is never the point at infinity.)
8. A sender asks for the uncompressed form explicitly and checks its own output for 97 bytes and `0x04`.
9. At the initiator a bad x_R, a sealed part that does not open, a bad sig_R and bad params are one and the same event: counter `hs2_bad`, the attempt stays open (6.5).

`K_ec` is the x-coordinate of the shared point as a **fixed 48-byte big-endian string. Leading zero bytes are kept** (SP 800-56A Rev. 3, Appendix C.2; the same rule as RFC 8446 §7.4.2).

## 4. Keys and identities

| Key | Holder | Stored as | Life |
|---|---|---|---|
| Server signing key | each server | 32-byte ML-DSA seed, mode 0600 in the 0700 state directory | until rotated |
| Peer signing key | each initiator | 32-byte seed, mode 0600 | until rotated |
| Peer public keys | the other side | 2592 bytes each | until rotated or revoked |
| Ephemeral ML-KEM and P-384 keys | initiator; the P-384 key of x_R at the responder | memory only | one handshake attempt |
| Session keys | both | memory only | at most 1 hour or 2^23 packets |
| Enrollment code | operator | memory of the daemon only | at most 10 minutes, one use |

- **One signing key belongs to one host.** A peer key MUST NOT be used on two hosts: their timestamps would not be in one increasing order, and each would lock the other out (7.3). A second WebAdmin host is a second peer.
- Every key pair (peer key, own key) has a **locator**: 16 bytes from the RNG, chosen by the responder at enrollment or rotation. It is sent in clear. It is not a hash of a key, so it reveals nothing about the key, but an observer can link handshakes that use the same locator (section 16.4).
- Public keys are never sent in clear after they are created (section 9 encrypts them). They are treated as confidential where this is free, but **no security claim depends on that**.
- A peer name is 1 to 63 bytes of `[A-Za-z0-9._-]`. It is local to each side and used in logs and `peers` output.

## 5. Datagram formats

Every datagram has a UDP payload of at most 1,200 bytes. With IPv6 and UDP headers that is 1,248 bytes, below the IPv6 minimum MTU of 1,280. Senders MUST set the don't-fragment option (`IP_DONTFRAG`, `IPV6_DONTFRAG`), so that the IP layer never creates fragments (RFC 8085 §3.2).

| Type | Name | Direction |
|---|---|---|
| 0x01 | HS1 | I to R |
| 0x02 | HS2 | R to I |
| 0x03 | DATA | both |
| 0x04 | EN1 | I to R |
| 0x05 | EN2 | R to I |

### 5.1 Handshake datagram (types 1, 2, 4, 5)

```
offset size  field
 0     1     type
 1     1     version        = 0x01
 2     1     suite          = 0x01
 3     1     frag_index     0 .. frag_count-1
 4     1     frag_count     fixed per type
 5     1     reserved       = 0
 6     2     msg_len        length of the reassembled body, fixed per type
 8     8     timestamp      microseconds since 1970-01-01 UTC, chosen by the initiator, echoed in the answer
16    16     locator        (EN1/EN2: the enrollment id)
32    16     hs_id          random per attempt, echoed in the answer
48     n     fragment       body[frag_index*1136 .. +n)
48+n  16     tag            T16(HMAC-SHA-384(ftk, all preceding bytes of this datagram))
```

`n` is 1,136 in every fragment except the last one. Overhead is 64 bytes. All lengths are constants of the type:

| Message | Body | Datagrams | Last datagram | UDP payload total | IPv4 total | IPv6 total |
|---|---|---|---|---|---|---|
| **HS1** | 6,816 | **6** | 1,200 | **7,200** | 7,368 | 7,488 |
| **HS2** | 6,340 | **6** | 724 | **6,724** | 6,892 | 7,012 |
| **EN1** | 9,088 | **8** | 1,200 | **9,600** | 9,824 | 9,984 |
| **EN2** | 9,012 | **8** | 1,124 | **9,524** | 9,748 | 9,908 |

Amplification: HS2/HS1 = **0.934**, EN2/EN1 = **0.992** (UDP payload). With IP and UDP headers at most 0.936 (HS, IPv6) and 0.992 (EN).

Because HS1 and EN1 fill every datagram, the first check of a responder is `length == 1200`.

### 5.2 HS1 body (6,816 bytes)

```
offset size  field
   0   1568  ek_I        ML-KEM-1024 encapsulation key, fresh
1568     97  x_I         P-384 public key, uncompressed (3.4), fresh
1665     32  params_I    (5.6)
1697   4627  sig_I       ML-DSA-87.Sign(sk_I, th1, ctx "KDCTL-v1 HS1")
6324    492  padding     zero; MUST be checked before the signature
```

### 5.3 HS2 body (6,340 bytes)

```
   0   1568  ct          ML-KEM-1024 ciphertext to ek_I
1568     97  x_R         P-384 public key, uncompressed, fresh
1665   4675  sealed_R    AEAD( params_R (32) || sig_R (4627) ) + tag 16
```

### 5.4 EN1 body (9,088 bytes) and EN2 body (9,012 bytes)

```
EN1    0   1568  ek_I
    1568     97  x_I
    1665   7331  sealed_E1   AEAD( params_I 32 || pk_I 2592 || name_I 64 || sig_I 4627 ) + 16
    8996     92  padding     zero

EN2    0   1568  ct
    1568     97  x_R
    1665   7347  sealed_E2   AEAD( params_R 32 || locator 16 || pk_R 2592 || name_R 64 || sig_R 4627 ) + 16
```

A name field is the name followed by zero bytes. The receiver checks it against the character set of section 4 and drops the message if it does not fit. A received name is a **suggestion for display and logs only**: the name of a peer is what root gave with `--name` (9.2), and the name of a server is what the client's operator gave.

### 5.5 DATA datagram (type 3)

```
 0   1   type = 0x03
 1   1   version = 0x01
 2   2   reserved = 0
 4   4   receiver_index    the index the receiver chose for this session
 8   8   packet_number     from 0, +1 per datagram sent in this direction, never reused
16   n   ciphertext        AEAD(frames), n >= 1
16+n 16  AEAD tag
```

Overhead is 32 bytes; a 1,200-byte datagram carries 1,168 bytes of frames. A version 1 sender MUST NOT send more than 1,200 bytes. A receiver MUST accept up to 1,452 bytes, so that a later sender can use path MTU discovery (RFC 8899) without a wire change.

The packet number is visible. Header protection as in RFC 9001 §5.4 is left out: it would hide a counter that traffic analysis shows anyway.

### 5.6 params (32 bytes)

```
 0  4  receiver_index          random, unique among the sender's live sessions, not 0
 4  4  initial_max_rpc         credit for all RPC streams of the session, in KiB
 8  4  initial_max_rpc_stream  credit per RPC stream, in KiB
12  4  initial_max_bulk        credit for all bulk streams of the session, in KiB
16  4  initial_max_bulk_stream credit per bulk stream, in KiB
20  2  max_rpc_streams         concurrent RPC streams the sender accepts
22  2  max_bulk_streams        concurrent bulk streams the sender accepts
24  1  frame_version           = 1
25  7  reserved = 0
```

RPC and bulk have separate credit (11.5). Validity: `initial_max_rpc` and `initial_max_rpc_stream` at least 64 in params_R and at least 1,024 in params_I (one complete message, 12.2), stream credit not above session credit, `frame_version` 1, reserved zero, `max_rpc_streams` at least 1 in params_R. The other stream counts may be 0. Defaults and the behaviour above a limit: 11.2.

## 6. Cryptography

### 6.1 Transcript

```
HDR(m) = type || version || suite || frag_count || msg_len || timestamp || locator || hs_id     (46 bytes)

th1 = H( H(PROTO_H) || HDR(HS1) || H(pk_I) || H(pk_R) || HS1.body[0..1697) )
      sig_I = ML-DSA-87.Sign(sk_I, th1, "KDCTL-v1 HS1")
th2 = H( th1 || sig_I || HDR(HS2) || ct || x_R )
th3 = H( th2 || params_R )
      sig_R = ML-DSA-87.Sign(sk_R, th3, "KDCTL-v1 HS2")
th4 = H( th2 || sealed_R )
```

Both signatures cover both public keys, the locator, the timestamp and both ephemeral shares of the initiator. sig_R also covers sig_I and the responder's shares. This excludes identity misbinding and unknown-key-share attacks.

`frag_index` and the datagram tags are not in the transcript: they belong to transport. The range of th1 ends where sig_I begins; the padding is checked to be zero instead.

### 6.2 Key schedule

```
K_pq  = ML-KEM-1024 shared secret (32)
K_ec  = P-384 ECDH shared secret (48)      fixed length, leading zeros kept (3.4)

PRK      = Extract( salt = H(PROTO_H), ikm = K_pq || K_ec )         ikm is 80 bytes
hs2_key  = KL(PRK, "hs2 key", th2, 32)     hs2_iv = KL(PRK, "hs2 iv", th2, 12)
sealed_R = AES-256-GCM(hs2_key, nonce = hs2_iv, aad = HDR(HS2), params_R || sig_R)

S_i2r = KL(PRK, "i2r", th4, 48)            key = KL(S_i2r, "key", "", 32)   iv = KL(S_i2r, "iv", "", 12)
S_r2i = KL(PRK, "r2i", th4, 48)            key = KL(S_r2i, "key", "", 32)   iv = KL(S_r2i, "iv", "", 12)
EXP   = KL(PRK, "export", th4, 48)         binds a rotation to its session (10.1)
```

- The combiner is the two-step KDF of SP 800-56C with concatenated secrets. SP 800-227 §4.6.2 approves such a combiner when at least one secret comes from an approved scheme; K_pq does, and it comes first. The ciphertext and both ephemeral keys enter through th2 and th4.
- Session keys stay secret if **either** ML-KEM-1024 or P-384 ECDH holds. Authentication rests on ML-DSA-87 alone.
- `hs2_key` encrypts exactly one message, so a fixed nonce is safe. The responder never sends an HS2 or EN2 a second time.

### 6.3 Enrollment key schedule

```
C      = the 20 secret bytes of the code;  fpr_R = T16(H(pk_R)), also in the code
PRK_E  = Extract( salt = H(PROTO_E), ikm = C )
eid    = KL(PRK_E, "enroll id", "", 16)                       used as the locator of EN1 and EN2
en1_key, en1_iv = KL(PRK_E, "en1 key" / "en1 iv", H(HDR(EN1) || ek_I || x_I), 32 / 12)
en_salt = KL(PRK_E, "en salt", "", 48)

e1 = H( H(PROTO_E) || HDR(EN1) || fpr_R || ek_I || x_I || params_I || pk_I || name_I )
     sig_I over e1, ctx "KDCTL-v1 EN1"
e2 = H( e1 || sig_I || HDR(EN2) || ct || x_R )
PRK = Extract( salt = en_salt, ikm = K_pq || K_ec )
en2_key, en2_iv = KL(PRK, "en2 key" / "en2 iv", e2, 32 / 12)
e3 = H( e2 || params_R || locator || pk_R || name_R )
     sig_R over e3, ctx "KDCTL-v1 EN2"
e4 = H( e2 || sealed_E2 )                                     takes the place of th4 for the session keys
```

The initiator MUST check `T16(H(pk_R)) == fpr_R` before it stores pk_R.

**Resending.** A resent HS1 or EN1 MUST be the stored, already protected datagrams, byte for byte. Signing again (ML-DSA is hedged, so the signature changes) and sealing again would encrypt two different plaintexts under the same `en1_key` and nonce. A new attempt has new ephemeral keys, a new `hs_id` and a new timestamp, and with them new keys.

### 6.4 DATA protection and limits

- nonce = iv XOR (4 zero bytes || packet_number), as in RFC 8446 §5.3. aad = the 16 header bytes.
- Each direction has its own key, and packet numbers never repeat under a key. A sender whose counter would exceed the limit MUST stop.

| Limit (per session) | Value | Basis |
|---|---|---|
| Start a new handshake | 7,000,000 packets sent or received, or 50 min | before the hard limits |
| Hard limit, packets per key | 2^23 (9.8 GB) | RFC 9001 §6.6. Appendix B.1.1 allows 2^28 for packets up to 2^11 bytes, so the margin is 32 times |
| Hard limit, age | 60 min | bounds what one leaked session key exposes |
| Failed authentications | 2^36 | far below the 2^52 of RFC 9001 §6.6 |
| Idle | 120 s | state only |

SP 800-38D §8.3 limits the number of invocations to 2^32 unless all IVs are 96-bit and deterministic, which they are here.

**There is no in-session key update.** A new session comes from a full handshake (about 2.2 ms of CPU at the responder) and brings fresh ephemeral keys. Old and new sessions overlap. RPC streams finish on the old one; a bulk transfer resumes on the new one at a chunk boundary (section 13.4).

### 6.5 ML-KEM-1024: checks and implicit rejection

- The responder MUST apply the encapsulation key check of FIPS 203 §7.2 (length and modulus) to ek_I. OpenSSL does this on import (out-of-range coefficients are refused). A failure is a silent drop.
- The initiator MUST check the length of ct (FIPS 203 §7.3). The fixed body length does this.
- **Decapsulation of a tampered ciphertext reports success and returns a pseudorandom secret** (FIPS 203 §6.3, Algorithm 18). FIPS 203 calls the internal flag secret. Therefore:
  1. The return value of `EVP_PKEY_decapsulate()` MUST NOT be read as "the ciphertext is genuine". Only opening `sealed_R` shows that.
  2. Every failure on HS2 or EN2 (bad x_R, a sealed part that does not open, bad sig_R, bad params) MUST be handled in one way, with one counter (`hs2_bad`), whatever the cause.
  3. After such a failure the initiator MUST keep its attempt open until its timer ends. An injected HS2 therefore does not *by itself* cancel a genuine one. What remains is the bound of the candidate table (7.1).
- Ephemeral ML-KEM and P-384 keys are used for one attempt only and never for a second one.

### 6.6 Datagram tag

```
FT      = Extract( salt = "KDCTL-v1 frag", ikm = H(pk_R) || H(pk_I) )
ftk_i2r = KL(FT, "frag i2r", locator, 48)       ftk_r2i = KL(FT, "frag r2i", locator, 48)
enrollment: ftk_* = KL(PRK_E, "frag i2r" / "frag r2i", eid, 48)
```

- The keys are computed once per locator and cached.
- The input is public-key material that both sides store already. No new secret is created, stored or distributed, so there is still no long-term PSK (R2).
- **What it gives:** an attacker who does not know *both* public keys cannot **forge** a datagram, that is, make one with contents, timestamp, `hs_id` or index of its own choice that passes the check.
- **What it does not give:**
  - **Protection against copies.** An observer can copy genuine datagrams as they pass and send them from other source addresses. Their tags are valid. Until `last_ts` advances (S10), such copies occupy slots, and a complete copied HS1 that arrives first is verified and answered (L2). For EN1 specifically (Appendix B #12), copies whose timestamp stays within `W` still pass S4 into S5–S9 so a legitimate client cannot be silenced by an attacker advancing `last_ts`, which means an on-path observer can spend the enrollment window's tag/verify budget (bounded by section 8.3; fail-closed). The check is stateless and cannot know the source address in advance.
  - **Authentication.** A party that once held both keys (for example a WebAdmin backup thief) can compute the tag. The budgets in section 8 are set for that attacker.

### 6.7 Randomness

- All keys, `hs_id`, indices and codes come from the OpenSSL private DRBG, seeded before `cap_enter()`. After the warm-up there were no denied calls and no path lookups in capability mode.
- `OSSL_KEM_PARAM_IKME` ("ikme") sets the encapsulation randomness. OpenSSL documents it as for testing only. It MUST NOT appear outside the known-answer self-test. The same holds for the ML-DSA parameters `deterministic` and `test-entropy`, and for `mu` and `message-encoding`, which change *what* is signed. A lint test checks the source for all of them (18.2).
- ML-DSA signing is hedged (FIPS 204 §3.4, the default), so a weak RNG at signing time does not expose the key.
- The process is started with `fork` + `exec` and does not fork after seeding. The egress helper is a separate program started by the manager and uses no randomness.
- **Snapshots of a running VM** (clone, restore) repeat two things:
  1. *DRBG state.* The implementation MUST reseed the DRBG with fresh kernel entropy before each handshake (`EVP_RAND_reseed`, prediction resistance).
  2. *Live sessions.* Two running copies of one session continue with the same key and the same packet numbers. That is **AES-GCM nonce reuse**: it exposes the XOR of plaintexts and the authentication key of that direction. Reseeding does not help. **After a restore or clone all live sessions MUST be discarded on the restored side**, by restarting `karidns-ctrl serve` (or `karidns`) and any running `call`, before the machine gets its network back. As a safety net the endpoint discards all sessions when the wall clock runs ahead of the monotonic clock by more than 5 s. That is not certain to come before the first packet, so the operator's rule stands.

### 6.8 Erasure

Ephemeral private keys, K_pq, K_ec, PRK and hs2 keys MUST be cleansed (`OPENSSL_cleanse`, `EVP_PKEY_free`) as soon as the traffic keys exist or the attempt ends. Session keys are cleansed when the session ends, the enrollment secret when its window ends. This includes the copies that a crypto library keeps in contexts that are used again: a context MUST NOT hold a key after the operation for which it was set. `src/ctl/` overwrites it with a key of zeros after each AEAD and HMAC operation, which needs no memory allocation for the AEAD.

## 7. Handshake processing

### 7.1 Initiator

1. Take the lock for (own key, server), so that parallel `call` processes choose increasing timestamps. Waiting for the lock counts against `--timeout`.
2. `timestamp = max(now, last_sent + 1)`. If it is more than **W** (120 s) ahead of `now`, do not send: report by how much `last_sent` is ahead, and that waiting or `karidns-ctrl reset-clock --server NAME` (10.4) solves it. Otherwise persist it as `last_sent` before sending.
3. Create fresh ML-KEM and P-384 keys, `hs_id`, and sign.
4. Send the six datagrams, and keep them.
5. If no HS2 is complete after 1 s, send **the same six datagrams once more, byte for byte** (6.3). Missing fragments fill the responder's slot, which lives 2 s.
6. If there is still no answer 3 s after step 4, start again from step 2 with new keys and a new timestamp. Later attempts wait 6 s, then 12 s. `call` gives up after its `--timeout` (default 15 s, everything included).
7. On HS2 datagrams: check source, header echo and tag, store them in the candidate table below, and try each new complete combination: decapsulate, derive, open `sealed_R`, verify `sig_R`, check params. The first one that passes installs the session. Release the lock.
8. Send a DATA packet at once (the request, or a PING). This confirms the keys to the responder.

**Candidate table.** One table per attempt; the last two attempts are kept, and an HS2 for either MUST be accepted.

| Rule | Value |
|---|---|
| Accepted into the table | datagram from the server's address and port, header equal to the attempt's, valid tag |
| Candidates per fragment position | **4**, first come. A datagram equal to a stored one is ignored. A fifth is dropped and counted |
| Combinations tried per attempt | each one once, at most **4,096** (HS2: all 4^6. EN2: the cap applies, 4^8 would be 65,536) |
| Memory | 6 x 4 x 1,136 = 27,264 bytes per attempt (EN2: 36,352) |
| Work per combination | ct and x_R lie in fragments 0 and 1, so at most 16 pairs need decapsulation and ECDH (about 16 x 0.45 ms = 7 ms); the rest is one AEAD opening of 4,675 bytes (about 6 us each, 25 ms in all). sig_R is verified only after a successful opening |
| **Opened, but sig_R is false** | **The pair (ct, x_R) is discarded at once: no other combination with the same ct and x_R is tried.** So at most 16 verifications per attempt, about 5 ms |

What this gives: a single stray or forged fragment no longer takes the only place. **What remains:** forged fragments need both public keys and the `hs_id` of a running attempt, so the attacker is an A2 that also sees HS1. It can place 4 forgeries for one position before the server has answered, and the attempt is lost. It can also make fragments that open under a key it chose itself. Each such *pair* (ct, x_R) then costs the client one verification of 322 us, and is discarded. Discarding is safe: without the genuine shared secrets nobody can make a sealed part that opens under the genuine pair, so an opening with a false sig_R proves that the pair is not the server's. All work together is at most about 40 ms of client CPU per attempt (7 + 25 + 5 ms). The attacker never gets a session accepted, because it cannot make sig_R. This is the same power over one peer as in L6. EN2 tags need the enrollment code instead of the public keys.

The 1 s timer follows RFC 8085 §3.1.1. **Loss.** With 5 % random loss all six fragments of HS1 arrive with 73.5 % for one copy and 98.5 % for two. HS2 is sent once: when HS1 was complete and HS2 loses a fragment, the resent HS1 is a replay and gets silence (S4), as R1 demands. One attempt therefore succeeds with 0.985 x 0.735 = **about 72 %**, two attempts with 92 %, and the three that fit into 15 s with 98 % (computed for independent losses).

Silence is all an initiator gets. `call` therefore prints the same text for every silent failure: "no answer: wrong address or port, firewall, clock off by more than the window, key unknown or revoked, or the server is down", and points to the server's log.

### 7.2 Responder: order of checks

The order is normative. Each step runs only if all earlier steps passed. Every failure is a silent drop with a counter.

| # | Check | Cost | State touched |
|---|---|---|---|
| S0 | Ingress governor allows reading (8.4) | - | - |
| S1 | Length is 1,200; type is 1 or 4; version, suite, `frag_count`, `msg_len`, `reserved` are the constants; `frag_index < frag_count` | ns | none |
| S2 | Locator known and not revoked (keyed hash table). Type 4: equals the id of the open enrollment window | ns | none |
| S3 | Source address allowed by `allow-from`, if configured | ns | none |
| S4 | `abs(timestamp - now) <= W` (W = 120 s), `timestamp > last_ts[locator]`, and the locator is not in recovery (7.3). EN1: only the first condition; `timestamp > last_ts` is checked after S9 (9.3) | ns | none |
| S5 | MAC budget (8.3), then the datagram tag in constant time | ~5 us | budget |
| S6 | Reassembly slot: find, or allocate within the caps (8.2) | ns | slot |
| S7 | Message complete; padding is zero; HS1: params valid | <1 us | slot |
| S8 | Verification budgets (8.3) | ns | budget |
| S9 | HS1: **ML-DSA-87 verify** of sig_I. EN1: open `sealed_E1`, check params and `name_I`, the key rules of 9.3, then verify | **322 us** | slot freed |
| S10 | `last_ts[locator] = timestamp` in memory; HS1: other slots of this locator with a timestamp not above it are freed; handshake budgets (8.3); room in the session table (7.4); memory and the starting credit of the session (11.5) are taken | ns | replay state |
| S11 | Import ek_I (FIPS 203 §7.2 check); check and import x_I (3.4) | 33 us + import, which S12 includes | - |
| S12 | P-384 keygen (165 us) and import + derive (365 us); encapsulate (48 us); key schedule | **~600 us** | - |
| S13 | ML-DSA-87 sign of sig_R | 1,009 us median, 1,200 mean, 3,982 p99 | - |
| S14 | **Persist `last_ts` durably** (`pwrite` + `fdatasync`). **EN1 skips this step:** its replay state is the window, which exists in memory only (7.3) | storage | disk |
| S15 | Install the session as *unconfirmed*; send HS2 | | session |

- Before S9 no asymmetric operation runs. Before S5 nothing is allocated.
- Work after S9 is about 1.8 ms, the whole handshake about 2.2 ms at the responder.
- S1 to S15 run to the end for one datagram before the next is read, and S4 runs for every datagram, also the one that completes a message. Two slots with the same HS1 can therefore not both be answered. For EN1 the datagram that completes the message decides in the same way whether its timestamp is new.
- A handshake that fails after S9 leaves the sessions of the peer as they are. The UNCONFIRMED session that a new one replaces goes at S15, not before.
- If S14 fails, no answer is sent (fail closed), the session is not created, and an ERROR is logged at most once a minute.
- A datagram whose timestamp is outside W is the usual sign of a wrong clock. To help the operator, the responder MAY check the tag of such a datagram and log, at most once a minute per peer: `peer NAME: handshake refused, its clock seems to differ by N s (possibly unverified: an old datagram sent again looks the same)`. This check has its own small budget (8.3) and never uses that of S5. Nothing is sent.

### 7.3 Replay protection

`last_ts` per locator is the largest timestamp that ever passed S9. S10 and S14 come before the first byte of the answer, so:

- **Same boot:** a replayed HS1 fails S4.
- **After a restart or crash, both copies of the record valid:** the persisted value is at least the timestamp of every HS1 that was ever answered. A replay fails S4, whatever the clock says.
- **State missing or damaged:** recovery, below.
- **New locator** (enrollment, rotation): `last_ts` starts at 0. No HS1 with this locator can have been recorded before. Both copies of its record are written before the locator is stored in `peers`.
- **Enrollment:** windows exist in memory only. After a restart no window is open, so a replayed EN1 fails S2. Within a window, an EN1 whose timestamp is not above `last_ts` is never answered; it is still verified, because it can carry a second key (9.3).

**Recovery.** The record of each locator exists twice (14.5). If **either** copy is invalid or missing at start, the newer value may be the lost one. The remaining copy is then only a lower bound, and MUST NOT be used as if it were current. For each affected locator:

1. `last_ts = max(valid copy if any, start + W)`, where start is the wall clock at the start of the daemon.
2. **Every handshake on this locator is rejected for 2W + 10 s (250 s) on the monotonic clock.**
3. If during this time the wall clock moves ahead of the monotonic clock by more than 5 s (a late NTP step), set `last_ts = max(last_ts, now + W)` and start the wait of step 2 again.
4. When the wait is over, write the value to the damaged copy, then to the other one. Until then the file stays as it is, so a restart in between begins recovery again.

*Why this is enough.* Let an HS1 with timestamp t have been answered when the server's wall clock showed a = real_time + e (where e is how far ahead the server's clock was at that moment; e <= 0 if accurate or behind). S4 gave `t <= a + W`. During the wait everything is rejected. When it ends, at least 2W + 10 s of real time have passed since the answer, and the server's clock shows `now = real_time_end - b` (where b is how far behind the server's clock is when the wait ends; b <= 0 if accurate or ahead). Then `now - t >= W + 10 s - (e + b)`. As long as `e + b < 10 s`, the window of S4 rejects this HS1 from then on. Steps 1 and 3 are a second barrier: they reject everything up to W after the start, or after a late step of the clock.

*What is assumed.* **The sum of how far the server's wall clock was ahead at the lost answer (`e`) and how far it is behind when the wait of 2W + 10 s ends (`b`) MUST be less than 10 s (`e + b < 10 s`)**, for example through `ntpd` keeping the clock accurate both before the loss and by the end of the wait. A server whose clock was far ahead at the lost answer and was then corrected, or whose clock is still behind when the wait ends, is not covered. R1 can be violated only if **both** of these are true:
- *The copy with the last answered timestamp is lost.* A crash or power loss does not do this: S14 has completed `fdatasync` before the answer leaves, and a torn write damages only the copy being written, for which no answer was sent. The other copy still has the last answered value, step 1 keeps it, and R1 holds whatever the clock says. The loss needs corrupted storage, or a disk or hypervisor that reported a completed `fsync` without having written.
- *The combined clock error `e + b` (ahead at the lost answer plus behind at the end of the wait) is 10 s or more.*

There is no periodic high-water mark of the wall clock on disk: it would help only in this combination, at the price of a write every minute for ever. If writing `replay` itself fails, no handshake is answered (S14): `karidns-ctrl` stays silent to new handshakes, and DNS goes on unaffected.

*Price.* A damaged record locks out its peer for about 4 minutes. A crash in the middle of S14 can cause this. Records are 64 bytes, so damage to a whole sector affects every peer with a record in it: 8 records in 512 bytes, 64 in 4,096. Peers whose records are intact in both copies are not affected. WARNING in the log for each affected peer, with the end of the wait and the reminder that the clock has to be right by then.

*Clock ahead during recovery.* If the wall clock was far *ahead* in step 1 or 3 and is corrected afterwards, `last_ts` lies in the future, and the peer stays locked out after the wait. `karictl remote peers` says until when; `karictl remote remove NAME` and a new enrollment end it at once (10.4).

An HS1 that was *not* answered (lost, or over budget) can be delivered later by someone else within W. See section 16.4, L2.

### 7.4 Session states at the responder

| State | Enters | Leaves |
|---|---|---|
| UNCONFIRMED | S15 | first valid DATA packet: CONFIRMED. 10 s without one: deleted |
| CONFIRMED | first valid DATA | limits of 6.4, CLOSE, revocation, idle: deleted |

- An UNCONFIRMED responder MUST NOT send DATA. HS2 is all that an unconfirmed peer can cause.
- At most 2 UNCONFIRMED and 4 CONFIRMED sessions per peer, **64 in total**. A new UNCONFIRMED session replaces the oldest UNCONFIRMED one of that peer. A new CONFIRMED session beyond the cap replaces the least recently used one of that peer. A new handshake never disturbs CONFIRMED sessions before it is confirmed.
- **Full table.** The last 16 of the 64 places are given only to peers that have no session. When no place is available, the new handshake replaces the peer's own oldest UNCONFIRMED session, and if there is none it is dropped silently after S10 (counter `sessions_full`, WARNING). **A session of another peer is never removed to make room**, neither CONFIRMED nor UNCONFIRMED.
- The receive credit announced in params_R is reserved before HS2 is sent (11.5).
- A session belongs to the peer key and the server key that authenticated it. When one of them is deleted, the session is deleted (10.1 to 10.3).
- A session is bound to the 5-tuple of its HS1. A DATA packet from another address is dropped. There is no roaming in version 1: a NAT rebinding costs one new handshake, and no one can redirect a bulk stream to a victim by rewriting a source address.
- DATA order of checks: length 33 to 1,452; version, reserved; index known; source matches; packet number not older than the window and not seen (RFC 4303 §3.4.3; the block method of RFC 6479 with a 4,096-packet window); **the session's failure budget is not empty (8.3)**; AEAD open; only then mark as seen. A failed opening takes one token from that session's budget, a successful one takes none.

### 7.5 No signals

The endpoint never sends an error, a version hint, a cookie, a reset or an ICMP message of its own. An authenticated CLOSE frame (11.7) exists inside a session only.

## 8. Denial of service

### 8.1 Attackers and what each can reach

| Attacker | Gets as far as | Cost per datagram |
|---|---|---|
| A0 off-path, knows nothing | S1 or S2 (a locator is 128 random bits) | one `recvmsg`, ~1.5 us |
| A1 on-path observer, knows a locator, no public keys | with invented datagrams: S5 (tag fails). **With copies of genuine datagrams that it sees before `last_ts` advances: S6 to S15, once per genuine HS1** (L2); for EN1 within `W`, copies also reach S5–S9 up to the window's tag/verify budget (Appendix B #12) | + ~5 us; one handshake that the peer has signed |
| A2 knows both public keys of a pair (old backup, stolen client files without the seed) | S9 (signature fails) | + 322 us per **six** datagrams |
| A3 a real peer with its key | everything, within its rights and the budgets per peer of 8.3 | ~2.2 ms per handshake |

### 8.2 Reassembly table

The table is a fixed array, allocated once at start. No allocation follows from a datagram.

| Parameter | Value |
|---|---|
| Slots | **64** |
| Slot size | 9,088 body + 256 metadata = 9,344 bytes; **598,016 bytes in total** |
| Slot key | (source address, source port, destination address, type, locator, hs_id) |
| Lifetime | **2 s** from the first fragment, never extended |
| Per locator | **8** slots |
| Per source **within one locator** | **4** slots per IPv4 address or IPv6 /64 |
| Enrollment (type 4) | 2 slots in total |
| Eviction | when a cap is hit, a uniformly random slot **within that cap's group** is replaced (same source and locator, else same locator, else enrollment). **When the table is full, a random slot of the locator that holds the most slots is replaced**; between equal locators the choice is random over all their slots |

**Why the locator with the most slots.** A genuine peer has one slot per attempt. As long as some locator holds two or more, the peer's slot is never the victim. With 64 slots this is certain while at most **62 other locators** are in use at the same moment, whatever the rate and the burst. (The enrollment window counts as one locator.) With a uniformly random victim, a burst from 25 known key pairs (800 new slots at once) would leave a genuine slot practically no chance. The choice needs no further memory: the counts come from the 64 entries themselves. The limit per source counts within one locator only: if it counted over all locators, an attacker with one known key pair could spoof the address of *another* peer and push out its slots.

Rules:
- Only a datagram with a valid tag allocates or fills a slot (S5 before S6).
- Offsets are not on the wire: the index alone gives the position, and every length is fixed. **Overlap cannot be expressed.**
- A second fragment with an index that is already present is ignored. The first one stays, whether the contents are equal or not. Nothing is compared or restarted.
- timestamp and locator are part of every fragment's tag, and all fragments of a slot MUST carry the same timestamp. Another value is a drop.
- A slot is freed at completion (before S9), at its timeout, or by eviction. There is no wait state after completion.
- The random victim comes from a fast non-cryptographic generator seeded from the DRBG at start. Predicting it gains nothing that the caps do not already allow.
- The initiator does not use this table. It has the candidate table of 7.1.

**Survival under attack.** A genuine HS1 arrives in one burst: under 0.1 ms at 1 Gbit/s, about 6 ms at 10 Mbit/s. A group of N slots into which R new slots per second are forced keeps a given slot for an assembly time d with probability (1 - 1/N)^(R*d). This holds for a random victim in the group; for the last two rows of the table it is a lower bound. R is bounded by the tag budgets of 8.3 (at most 54/s per locator; 5,000/s + 4/s per locator in total) (computed):

| Attack | Group | New slots/s | d = 1 ms | d = 10 ms |
|---|---|---|---|---|
| on the peer's own locator | 8 | 54 | 99.3 % | 93 % |
| the same, with the peer's own address spoofed | 4 | 54 | 98 % | 86 % |
| on up to 62 other locators | never evicted | up to 3,348 | 100 % | 100 % |
| on 100 other locators | 64 | 5,400 | >= 92 % | >= 43 % |
| on all 512 locators | 64 | 7,048 | >= 89 % | >= 33 % |

The table shows the steady rates. **Full buckets add a burst**: 36 slots on one locator (12 + 24), 1,700 on 100 locators (100 x 12 + 500). A burst that falls into the assembly time of a genuine message on the *same* locator, or that comes from clearly more than 62 other locators, evicts it almost certainly. After the burst the steady rates apply, and the next attempt has the chances above.

**An attack on one locator can still lock out that one peer**, by using up its budgets (section 16.4, L6).

### 8.3 Budgets

Token buckets, refilled from `CLOCK_MONOTONIC` by elapsed time, never by tick count (`kern.hz=100` gives 10 ms steps on VMs).

Tags and verifications have two levels. **A shared pool alone would let a few locators stop all peers** (5 observed locators would empty one for the tags, 25 known key pairs one for the verifications). Therefore every locator owns a small guaranteed budget that no one else can use:

1. **Guarantee.** The locator's own bucket is asked first. It draws on no other bucket: not on the shared pool, and not on the limit per source.
2. **Shared part.** Only when the guarantee is empty: the locator's cap, the limit per source and the shared pool must *all* have a token.

| Budget | Rate | Burst | CPU ceiling on the reference machine |
|---|---|---|---|
| Tags: **guarantee per locator** | **4/s** | **12** | 513 x 4 x 5 us = **1.0 %** |
| Tags: shared pool | 5,000/s | 500 | 2.5 % |
| Tags: cap per locator in the shared part | **50/s** | 24 | - |
| of this cap: only for the source address of the peer's last good handshake | 20/s | 12 | - |
| Verify: **guarantee per locator** | **0.2/s** | **2** | 513 x 0.2 x 322 us = **3.3 %** |
| Verify: shared pool | 100/s | 50 | 3.2 % |
| Verify: per source, shared part | 8/s | 16 | - |
| Verify: cap per locator in the shared part | 4/s | 8 | - |
| of this cap: only for the source address of the last good handshake | 2/s | 4 | - |
| Successful handshakes, all | 20/s | 20 | 3.7 % (20 x 1.83 ms after S9) |
| Successful handshakes, per peer | 1/s | 4 | - |
| **Failed DATA authentications, per session** | 100/s | 200 | 64 x 100 x 2 us = 1.3 % |
| KEY_ROTATE verification, per peer, **separate from S8** | 1 request/min | 3 | 256 peers x 2 verifications: 0.3 % |
| NEXT_KEY signatures, all (10.2) | 2 pairs/s | 4 | 0.5 % |
| Clock-difference check (7.2), all | 1/s | 4 | ~0 |

- 513 = 512 locators (256 peers with two each) and the enrollment window, which counts as one locator.
- **A genuine attempt fits into the guarantee:** 12 datagrams with the resend, one verification. After two attempts in a row the guarantee allows one every 5 s, which is about the pace of 7.1. (EN1 has 16 datagrams with the resend; the last 4 may need the shared part.)
- Tag guarantee and tag cap are per locator, not per peer key: during a rotation the new locator has its own.
- **What an empty budget means:** a tag or verify budget: the message is dropped, with its slot in the case of S8; the next attempt has a new timestamp and is judged again. A session's failure budget: DATA for *this session* is dropped unopened until a token comes back. Other sessions do not notice. `receiver_index` is visible and the source can be spoofed, so an observer can slow or stop one session this way, not all.
- **In-session verification has its own budget.** An A2 that floods the verify budget of a locator cannot block the KEY_ROTATE that would end the attack *by exhausting the handshake verify budget*. It can still disturb the session that carries KEY_ROTATE: false DATA uses up that session's failure budget (above), and an attacker on the path can drop packets.
- The full verify guarantee of all locators at once is a burst of 513 x 2 x 322 us = 0.33 s. It needs the public keys of all peers. It delays the control channel once, and DNS only through competition for the CPU at `nice` +10.

The measured ceiling without a budget would be about 3,100 verifications per second per core. The two verify budgets together allow 203. On a host three times slower they cost about 20 % of one core at most, and with few peers about half of that (10 peers: 102/s). The rates are compile-time constants; `karidns-ctrl` prints them at start.

### 8.4 Ingress governor

A flood of junk costs the process one system call per datagram. The governor bounds it:
- at most 64 datagrams per wake-up;
- when more than **20,000 rejected datagrams per second** have been read (bucket, burst 1,000), the process stops reading the socket for 20 ms and lets the kernel's socket buffer (512 KiB) overflow. That is about 3 % of a core.

This is intended: the control channel yields, DNS does not. **The price is that a flood well above 20,000 packets/s makes the port unusable, not only slow, and the sender needs no knowledge at all (A0).** If the kernel drops at random and a share q of the datagrams is read, all six fragments arrive with q^6 for one copy and (1 - (1-q)^2)^6 with the resend:

| Flood | q | One copy | With the resend |
|---|---|---|---|
| 20,000/s | ~1 | ~100 % | ~100 % |
| 25,000/s | 0.8 | 26 % | 78 % |
| 40,000/s | 0.5 | 1.6 % | 18 % |
| 200,000/s | 0.1 | 0.0001 % | 0.005 % |

**Measured** (4 CPUs of an x86-64 server, plain DNS at 600,000 queries/s beside it, `call --timeout 5`, which repeats its attempt): all calls succeeded up to 20,000/s, 8 of 11 at 40,000/s and 4 of 9 at 200,000/s with short datagrams. This is better than the table, because the kernel does not drop at random: the six datagrams of a message come together, and there is room for a time after each reading. A larger socket buffer does not help. Above 20,000/s it is full whatever its size, and only the waiting time grows. The flood cost DNS what the same flood of a closed port costs; `karidns-ctrl` used at most 0.09 of a core.

Confirmed sessions share the socket and lose the same share of their packets. The remedy is a packet filter in front of the port that admits only the peers' addresses (L1). Local `karictl` is not affected.

### 8.5 Protection of DNS

- The process is separate, has its own user, runs at `nice` +10 (set by the manager before `exec`), and shares no lock, memory or socket with the Backend or the routers.
- Sum of all ceilings under every attack at once, on the reference machine:

| Item | % of one core |
|---|---|
| Governor: 20,000/s x 1.5 us | 3.0 |
| Tags: shared + guarantee | 2.5 + 1.0 |
| Verify: shared + guarantee | 3.2 + 3.3 |
| Successful handshakes after S9 | 3.7 |
| Failed DATA | 1.3 |
| KEY_ROTATE, NEXT_KEY | 0.3 + 0.5 |
| **Total** | **about 19** |

  Without any peer key: A0 reaches the governor only, 3.0 %. A1, who has seen a locator and a `receiver_index`, reaches the governor, the tags and false DATA: 3.0 + 3.5 + 1.3 = **about 7.8 %** (6.5 % without the DATA). The guarantees reach their ceiling only with 256 peers that all have two keys. With 10 peers and one key each the total is about 14 %. Work for authorised RPCs and bulk data is not in this sum; 8.3, 11.4 and 12.4a limit it.
- The kernel's cost of receiving the packets is the same as for any closed port and is not controlled here.
- Memory is bounded: section 14.6.
- The adversarial tests measure DNS throughput and latency under each attack (section 18.1, group H).

### 8.6 Amplification

A responder sends handshake bytes only in S15. By then it has received six datagrams of 1,200 bytes from the same source for this very message. It sends 6,724. The ratio is at most 0.934 per message (EN: 0.992), and any lost, duplicate or rejected fragment lowers it. In a CONFIRMED session the peer has shown that it receives at its address: the first DATA packet needs keys derived from HS2.

## 9. Enrollment

### 9.1 Local control: a socket that bypasses the Backend

The manager creates `/var/run/karidns/ctrl-admin.sock` before the forks: owner root, mode 0600, in a directory that only root can write. It passes the listening descriptor to `karidns-ctrl` only. `karidns-ctrl` checks `getpeereid()` = uid 0 on every connection.

`karictl remote enroll | approve | cancel | peers | revoke | remove | rotate | show` connects to **this** socket, never to `control.sock`. The Backend has no descriptor, path or message for enrollment. A compromised Backend cannot open a window, approve or add a peer, or change rights.

### 9.2 Procedure

**This happens once per peer, when it is enrolled. No later connection asks anyone for approval.**

1. On the DNS host, root runs `karictl remote enroll --name webadmin1 --allow read,reload-zone`. Name and rights are fixed here, by root; the client cannot ask for others. The default right is `read`. For automation, root adds `--expect-fingerprint FPR` or `--pubkey FILE` (9.4).
2. The daemon creates 20 random bytes C and prints the code once:
   `version (1) || C (20) || fpr_R (16) || T3(H(preceding 37 bytes))` = 40 bytes = 64 characters of RFC 4648 base32, in 8 groups of 8. The last 3 bytes detect typing errors.
3. The operator carries the code to the client over a trusted path (an existing SSH session) and runs `karidns-ctrl enroll --server ADDR:PORT --name ns1`, which reads the code from the terminal or stdin, never from argv. The client creates its key if it has none, and **prints its own fingerprint**.
4. The client sends EN1. The daemon runs S0 to S15 with these differences: S2 compares the enrollment id; S9 opens `sealed_E1` and uses pk_I from inside it; S14 is skipped, because the window and its `last_ts` exist in memory only. If a fingerprint was given in step 1 and pk_I does not match, the daemon closes the window at once, sends **nothing**, and logs CRIT.
5. The daemon answers EN2 and binds the window to H(pk_I). The peer is now **PENDING**: it exists in the daemon's memory, is not in `peers`, and has no rights.
6. The client verifies fpr_R and sig_R, stores pk_R and the locator durably, marked "not approved yet", and sends ENROLL_CONFIRM as its first DATA message. **ENROLL_CONFIRM is the only operation that an enrollment session accepts, before and after the approval**; any other gets DENIED. While it waits, the daemon answers IN_PROGRESS (flag MORE), and the client prints: "Waiting for approval on the server. Fingerprint of this host: ...".
7. After ENROLL_CONFIRM the waiting `karictl remote enroll` shows the peer's address, the name the client suggested, and the fingerprint, and asks:
   ```
   Key fingerprint:  1f3a 90c2 ...  (32 hexadecimal digits)
   Compare it with the one shown on the client.  Approve? [y/N]
   ```
   Only `y` or `yes` approves. Anything else, end of input or the end of the window rejects. The question is read from the terminal, never from stdin; without a terminal and without step 1's fingerprint, `enroll` refuses to start.
8. On approval the daemon writes both copies of the `replay` record, then `peers` (14.5), makes the peer ACTIVE, closes the window, logs `peer webadmin1 enrolled and approved, key fingerprint ...`, and answers OK. The client removes its mark, ends the enrollment session and connects with a normal handshake.
9. On rejection the locator is discarded, the answer is DENIED, the session is deleted, the window closes, and NOTICE is logged. The client deletes what it stored in step 6.

If the terminal of step 7 is lost, the window stays open for the rest of its time, and root can decide with `karictl remote approve NAME FPR` (the full fingerprint is a required argument) or `karictl remote cancel`. If the final OK is lost, the client's next normal handshake works or stays silent; it treats its mark as removed after the first success.

### 9.3 Rules

- Entropy of C is **160 bits**, above the required 128. No PAKE is used: at this entropy guessing is not possible, online or offline.
- One window at a time. Opening a second one requires closing the first. The window lasts 10 minutes at most (`--minutes`, 1 to 10), measured on the monotonic clock, **and includes the wait for approval**.
- **There is no option that switches the approval off.** `--no-approve`, `--auto-approve` or anything with that effect MUST NOT be added: it would end up in scripts and undo the default. Automation uses 9.4, which loses no security.
- The window stays open until the decision, not only until ENROLL_CONFIRM. Before the binding any valid EN1 is accepted. After it, only EN1 with the same pk_I and a larger timestamp (EN2 may have been lost). A valid EN1 with **another** key means that two parties know the code: the window closes at once, a PENDING peer is discarded, nothing is enrolled, and CRIT is logged. **This holds for every valid EN1 within W, also when its timestamp is not above `last_ts`.** Otherwise a thief who enrolls first with a timestamp ahead of the clock would keep the genuine client's EN1 from being looked at. Such an EN1 passes the budgets of S5 and S8 and the checks of S9 like any other. With the bound key, or if it is not valid, it is dropped silently and changes neither `last_ts` nor the window.
- Invalid EN1 datagrams do not close the window. Otherwise an observer, who sees the enrollment id, could cancel every enrollment.
- Key rules, for pk_I here and for pk_new in 10.1. Refused are: a key whose hash is in the revoked list; **the server's own key, current or NEXT (self-enrollment, pk_I = pk_R)**; a key that another peer already has. An EN1 with the right code, a valid signature and a refused key gets 0 bytes like any other, but the server logs a NOTICE once per window and says it on the socket of `enroll`: root waits for this client, and nobody else could tell it why nothing happens. Such an EN1 neither binds nor closes the window. They are checked again when the peer is approved, because another peer can have got the key meanwhile; then the window closes and nothing is enrolled. KEY_ROTATE also refuses the key to which an open window is bound. The client in turn refuses an EN2 whose pk_R is its own key.
- The window and a PENDING peer are never written to disk. A restart discards both.
- While a window is open, `rotate --server-key --finish` is refused with BUSY (10.2): the code and EN2 name the server key that `--finish` would delete.
- After expiry, cancellation, rejection or success, EN1 is an unknown locator: 0 bytes.

**What a stolen code is worth.** Someone who has the code and is faster than the genuine client gets EN2 (the server's public key, its name, a locator that is discarded) and a PENDING entry without rights. Root sees a fingerprint that is not the client's, and the genuine client's own EN1 closes the window with CRIT. This alarm is a second line, not the protection: the thief can keep the genuine client's datagrams away, or use up the budgets of the window (8.3) with EN1 of its own. **Comparing the fingerprint over another path, or giving it in advance (`--expect-fingerprint`, `--pubkey`), is always required.** With 9.4 the thief gets 0 bytes. Approving without comparing gives this up; no protocol can prevent that.

### 9.4 Enrollment without a person: a fingerprint given in advance

1. On the client: `karidns-ctrl keygen --name ns1 [--pubkey-out FILE]` creates the key and prints its fingerprint.
2. On the server: `karictl remote enroll --name webadmin1 --allow read --expect-fingerprint FPR`, or `--pubkey FILE` with the 2,592-byte key, whose fingerprint is computed. The code goes to stdout.
3. The client enrolls as in 9.2. If pk_I matches, the peer is approved at ENROLL_CONFIRM without a question. If the first valid EN1 carries another key, it is **rejected at once and the window closes** (9.2 step 4), and the command exits with an error.

The comparison is over all 16 bytes of the fingerprint, or the whole key with `--pubkey`.

## 10. Rotation, revocation, clock recovery

### 10.1 Rotation of a peer key

1. The peer creates a new key and calls KEY_ROTATE in a CONFIRMED session with: pk_new, `sig_old = Sign(sk_old, m, "KDCTL-v1 ROT-OLD")`, `sig_new = Sign(sk_new, m, "KDCTL-v1 ROT-NEW")`, where `m = H(EXP || role || H(pk_old) || H(pk_new) || H(pk_other))`, role is one byte (0x01 a peer key, 0x02 a server key) and pk_other is the other side's key in this session. EXP ties the request to this session. `sig_new` proves possession.
2. The responder checks its KEY_ROTATE budget (8.3, **separate from S8**), the key rules of 9.3, and both signatures. It stores pk_new as **PENDING** with a new locator, durably (`replay` record first, then `peers`), and returns the locator.
3. **Both keys work.** The peer switches to the new one, and keeps the old one until a session with the new one is confirmed. That first CONFIRMED session makes the new key ACTIVE and deletes the old key and locator, durably, before the answer to its first request. **All other sessions of the peer, which the old key authenticated, are deleted in the same step.** No CLOSE is sent. Results of requests that were running are available with RESULT, because the table of 12.5 belongs to the peer; bulk transfers resume (13.4).
4. A PENDING key that is not used within 7 days is deleted. The old key stays valid. An interrupted rotation therefore never locks a peer out: when the new key gets no answer, the peer goes back to the old one.
5. **While the server has a NEXT key (10.2), KEY_ROTATE is refused with BUSY.**

A peer has at most two keys. KEY_ROTATE while one is PENDING replaces the PENDING one: the old PENDING key leaves `peers` durably **before** the record of the new one is written (order in 14.5), so a peer never has three locators. A crash in between leaves the peer with its ACTIVE key only, which works, and the peer calls KEY_ROTATE again. Name and rights do not change.

**Rotation is for keys that are not suspected.** Whoever holds a stolen key can call KEY_ROTATE first and lock the genuine peer out while keeping the access. **If a key may have been compromised, use `revoke` and enroll again; never `rotate`.** The help text of the command says so.

### 10.2 Rotation of the server key

1. `karictl remote rotate --server-key` creates a new seed as NEXT, durably. The current key stays in use. **The command is refused with BUSY, and lists the peers, while any peer has a PENDING key.** With `--drop-pending` root deletes those PENDING keys first; the peers' old keys keep working (10.1 step 4), so no one is locked out and no peer can hold up the rotation. `peers` is written first, with every locator on the current key and without confirmations, then `server.key` with NEXT: what an earlier `--finish` left in `peers` must not be read as a statement about the new NEXT. If either write fails, there is no NEXT.
2. In each following session the server answers the first HELLO with NEXT_KEY: pk_next, a new locator, and signatures by both server keys as in 10.1 with role 0x02. The message contains EXP, so it is valid for this session only. **It is signed once per session and kept with the session; every further HELLO gets the same bytes.** Signing has its own budget (8.3); when it is empty, HELLO is answered without NEXT_KEY and a later HELLO tries again. The locator is chosen once per peer, not per session, and is stored durably before it is first sent. The peer stores the key and confirms with KEY_NEXT_ACK.
3. The locator decides which server key signs. Peers that have confirmed use the new one.
4. `karictl remote show` lists peers without confirmation. `rotate --server-key --finish` deletes the old key, its locators, and **the sessions that it authenticated**. Peers that have not confirmed must be enrolled again; the command names them and requires `--force`. **While an enrollment window is open, `--finish` is refused with BUSY, also with `--force`**, and changes nothing. Root waits for the window to end or closes it with `karictl remote cancel`; the message says so. A window whose time is over does not count as open.

**One side at a time.** Locators belong to pairs of keys. With both sides in rotation a peer would need four. The two guards (10.1 step 5, 10.2 step 1) are checked in the same single-threaded process, so they cannot miss each other. A peer therefore has **at most two locators**, and 512 `replay` records are enough for 256 peers. A peer enrolled while NEXT exists gets a locator for the current key first, and NEXT_KEY in its first session.

If the *server's* key may have been compromised, the same rule as above applies: the thief can sign as this server. Close an open enrollment window with `cancel`, create a new key with `rotate --server-key --finish --force` at once, and enroll all peers again.

### 10.3 Revocation and removal

`karictl remote revoke NAME`, local only, in this order: (1) write the peer table without the peer and with H(pk) of all its keys in the revoked list, `fsync`, rename, `fsync` the directory; (2) delete locators, slots and sessions in memory; (3) send FLUSH to the egress helper and wait for its answer, at most 1 s (14.2); (4) report success. No CLOSE is sent, also not in an open session.

**From the end of (3) on the peer gets 0 bytes.** Between (2) and (3) datagrams that were already in the queue to the helper may still leave. If the helper does not answer in time, both processes are restarted, which empties the queue. A command that the Backend has already accepted is not recalled; `revoke` prints any such command.

If (1) fails, the peer is still removed from memory, the command reports an ERROR, and the daemon logs CRIT, because a restart would bring the peer back. The daemon remembers that the file is behind: the same command again writes it, and so does every other change of `peers` that succeeds, with a NOTICE. The repeated command reports success in both cases, until another peer is enrolled under that name.

The revoked list holds at most 16,384 hashes. A revocation MUST NOT fail for want of room: when the list is full the oldest hash goes, with a WARNING. That key could then be enrolled again, but only with a new code and a new approval.

`karictl remote remove NAME` does the same in the same order, but puts nothing on the revoked list. It is for a host that is given up, and for a peer that is locked out because a clock was ahead (10.4). The same key can be enrolled again with a new code and a new approval. The peer then has a new locator, and whatever was recorded for the old one fails S2. If the change cannot be stored, the same command is repeated: `remove` after `remove`, `revoke` after `revoke`.

**If somebody else may have the key, `revoke` is the right command, not `remove`.** Without a new code nobody gets in with a removed key either, but nothing would stop that key from being enrolled again.

### 10.4 Clock problems

| Situation | Effect | Recovery |
|---|---|---|
| Peer clock wrong by more than W | silence; the server logs the difference, possibly unverified (7.2) | correct the clock |
| Peer clock was ahead by less than W, then corrected | none: the peer uses `last_sent + 1`, which 7.1 allows up to W ahead. Close to W the server may stay silent until its clock has moved on; the retries cover that | - |
| Peer clock was ahead by more than W (no handshake succeeded), then corrected | the client refuses to send (7.1 step 2) | `karidns-ctrl reset-clock --server NAME` **on the client** |
| Server clock wrong | all peers silent | correct the clock; nothing else is needed if no handshake succeeded meanwhile |
| Server **and** peer were both far ahead, handshakes succeeded, then both were corrected | `last_ts` and `last_sent` lie in the future: long lockout | `karidns-ctrl reset-clock` on the client; on the server wait until that time has passed (`karictl remote peers` says until when), or `karictl remote remove NAME` and a new enrollment, with the same key |
| Server clock jumps back while running | peers rejected until corrected | WARNING when wall time falls behind monotonic time by more than 5 s |
| `replay` record damaged | the peers whose records are damaged wait about 4 minutes (7.3) | none needed, **if the clock error sum `e + b < 10 s`** (clock was not far ahead at the lost answer and is right by the end of the wait; otherwise a replay can occur if the newer copy was lost to storage corruption) |
| The same, but the server's clock was far ahead at the start or during the wait, and was corrected later | recovery has written a `last_ts` in the future: long lockout after the wait | the same, for each affected peer |

**Client side.** `karidns-ctrl reset-clock --server NAME` removes `last_sent`, under the lock of 7.1. This is safe: the responder alone decides what is new, and every attempt has fresh ephemeral keys. The worst result is silence.

**Server side.** There is no command that lowers `last_ts`. When it lies in the future, handshakes with timestamps up to it may have been recorded, and each of them would become valid when its time comes. They would have to stay refused until then, and the peer with them, so such a command could not let it in any earlier. Two things help instead:

- `karictl remote peers` shows until when a peer is out: `last_ts` if it is more than W ahead of the clock, or the end of the recovery wait (7.3), whichever is later. From then on a client whose clock is right gets in.
- `karictl remote remove NAME` and a new enrollment (10.3) let it in at once. The new locator starts with `last_ts` = 0, and nothing can have been recorded for it.

NTP is a documented requirement, on both sides. The boot order SHOULD start `ntpd` with an initial step before `karidns`. On the server the clock MUST be right at the latest when a recovery wait ends (7.3).

## 11. Data channel

### 11.1 Frames

The plaintext of a DATA packet is one or more frames: `type (1) || flags (1) || length (2) || body`. A frame never spans packets. An unknown frame type closes the session with FRAME_ERROR: extensions come with a new `frame_version`.

| Type | Name | Body | Ack-eliciting |
|---|---|---|---|
| 0x00 | PADDING | zeros | no |
| 0x01 | PING | empty | yes |
| 0x02 | ACK | 11.3 | no |
| 0x03 | CLOSE | code (2), text up to 128 | no |
| 0x10 | STREAM | stream_id (4), offset (8), data; flag 0x01 = FIN | yes |
| 0x11 | MAX_DATA | class (1): 0 RPC, 1 bulk; limit (8) | yes |
| 0x12 | MAX_STREAM_DATA | stream_id (4), limit (8) | yes |
| 0x13 | RESET_STREAM | stream_id (4), code (2), final size (8) | yes |
| 0x14 | STOP_STREAM | stream_id (4), code (2) | yes |

A full packet carries 1,152 bytes of stream data (1,168 - 4 - 12).

### 11.2 Streams

- `stream_id`: bit 0 = opened by the responder; bit 1 = bulk; the rest counts up from 0 per kind. An id is used once per session.
- A stream is an ordered byte sequence in each direction, ended by FIN. The final size never changes.
- **Number of streams.** An endpoint announces in its params how many streams the *other* side may have open at the same time in this session:

| Field | Responder (`serve`) | Initiator (`call`) |
|---|---|---|
| `max_rpc_streams` | **16** | **0**: in version 1 the responder opens no RPC stream |
| `max_bulk_streams` | **2** (the 8 KiB of starting credit are 2 x 4 KiB, 11.5) | **0**: streams that the responder opens are reserved for later object types |

- **End of a stream.** Each direction ends with FIN (and all bytes up to the final size received) or with RESET_STREAM. A stream is closed, and no longer counts, when the endpoint has the end of the other direction and an ACK for the end of its own. STOP_STREAM asks the other side to end its direction; it MUST answer with RESET_STREAM unless it has already sent FIN. A responder that resets an RPC stream for this reason also discards the request: its bytes count as consumed, also those that arrive later, and it is not executed if it has not started. An RPC request that is incomplete, or a bulk stream, without any new byte or ACK for 30 s is ended with RESET_STREAM and STOP_STREAM, code TIMEOUT. The time during which an operation runs does not count; `deadline_ms` limits it. The end of the session ends all its streams.
- **Above the limit.** An opener MUST NOT exceed the announced number. The two sides can see the end of a stream at slightly different times, so one stream too many is not an error of the session: the receiver discards its data, executes nothing, and answers RESET_STREAM and STOP_STREAM with code BUSY. The opener may repeat the request on a new stream with the same request_id. More than twice the announced number open at once closes the session with FLOW_ERROR. With an announced 0, any such stream does so.
- The code in RESET_STREAM and STOP_STREAM is a status code of 12.6.
- The bytes of a stream that was reset or refused count as consumed up to its final size (11.5).
- Data at an offset that was already received MAY be dropped without comparison. Data beyond a limit closes the session with FLOW_ERROR.
- Buffers for out-of-order data come from the credit that was reserved for them (11.5), so they are bounded.

### 11.3 Acknowledgement and loss

ACK body: `largest (8) || delay_us (4) || first_len (4) || n (1) || n x ( gap (4) || len (4) )`, n at most 31. It lists received packet numbers downwards from `largest`: a selective ACK. An ACK for a packet that was never sent closes the session.

- A receiver acknowledges after 2 ack-eliciting packets or 25 ms, and at once when a packet arrives out of order.
- Lost packets are never resent as such. Their frames go into new packets with new numbers. RTT samples are therefore never ambiguous (RFC 8085 §3.1.1, Karn).
- Loss detection follows RFC 9002 §6: 3 packets or 9/8 RTT. PTO = srtt + max(4*rttvar, granularity) + 25 ms, doubled per expiry. Granularity is the larger of 1 ms and the measured timer step (10 ms on `hz=100`).
- The first RTT value is the handshake's round trip if it was not resent, else 1 s.
- **NACK:** a gap in the ACK ranges is the negative acknowledgement at packet level. At object level BULK_NACK names chunks whose hash failed (13.3).
- **Optimistic acknowledgement.** An authenticated peer can acknowledge packets that it has not received, as long as they were sent, and so keep the sender's congestion window open. Version 1 does not detect this. The damage is bounded by `bulk-rate-limit` and needs a peer's key (L11).

### 11.4 Congestion control and pacing

A window-based, TCP-like controller, as RFC 8085 §3.1.2 asks of bulk senders. AIMD in the form of RFC 9002 §7:

| Item | Value |
|---|---|
| Initial window | 10 packets (12,000 bytes) |
| Minimum window | 2 packets |
| Slow start | + acknowledged bytes, until the first loss |
| Congestion avoidance | + one packet per round trip |
| Loss event | window x 0.5, once per round trip |
| Persistent congestion | 3 PTO without an acknowledgement: minimum window |
| Pacing | 1.25 x window / srtt, bursts of at most 10 packets (RFC 8085 §3.1.6) |
| Upper limit | `bulk-rate-limit`, default 100 Mbit/s, across all sessions |

The upper limit exists to protect DNS on the same interface. A sender MUST have at most **1,024 packets in flight per session** (matches the per-session sent-packet table of 14.6 and Appendix A; a 1 MiB bulk window is ~911 packets, so normal transfers do not hit this cap). RPC streams have priority over bulk streams in every packet. ECN is not used.

### 11.5 Flow control

**Credit classes.** Every session has two separate credits: one for all RPC streams, one for all bulk streams (`stream_id` bit 1 decides). Each stream has a limit of its own as well. Limits are absolute byte counts, they only grow, and a smaller value is ignored. Bulk data can therefore never use up the credit that an RPC needs.

**Credit is a promise and is backed by memory.** A receiver MUST reserve pool bytes *before* it announces credit, in params or in a MAX_* frame. Credit cannot be taken back, so "BUSY when the pool is empty" would come too late. Sizes at the responder:

| Item | Size | Reserved |
|---|---|---|
| RPC credit per session | 64 KiB, the same for one stream | before HS2 |
| Bulk credit per session at the start | 8 KiB, 4 KiB per stream: enough for the control messages of 13.2 (at most 2,058 bytes each) | before HS2 |
| Bulk window of an accepted transfer | 128 KiB, may grow to 1 MiB | when the transfer is accepted, or when the window grows |
| Verification buffer of an accepted incoming transfer | chunk_size + 64 bytes (13.3) | when the transfer is accepted |
| **All bulk memory of one peer** | **at most 1,280 KiB**, over all its sessions | |
| of this, kept free for the starting credit of its sessions | 7 x 8 KiB: 4 CONFIRMED, 2 UNCONFIRMED, and one that replaces another. Transfers get at most 1,224 KiB | always |

- The first two rows are 72 KiB x 64 sessions = 4,608 KiB, set aside for good. The other 3,584 KiB of the 8 MiB receive pool are for transfers. One transfer with the largest chunk needs 1,024 KiB + 64 bytes + 128 KiB and fits the part of one peer that transfers may use. Transfers can therefore never keep their own peer from a rekey.
- A transfer for which the reservation fails is refused with BUSY. A window that cannot grow stays as it is. Nothing that was granted is ever withdrawn.
- **Complete messages.** The size of an RPC message is known before it is sent. A sender MUST NOT start one unless the free RPC credit of session and stream covers all of it. Two half-sent requests can therefore not block each other. A receiver MUST offer at least the largest message it accepts: 64 KiB at the responder, 1 MiB at the initiator (5.6).
- **Consumed** means: the bytes have left the receive memory. A request that waits for its turn keeps its bytes there until it has been passed on or answered; `deadline_ms` limits that time.
- **New limits, RPC.** A receiver announces `consumed + window` for the session **after every consumed RPC message**, whatever its size, and for the stream as well when the message had the flag MORE. Waiting for half of the window would block for ever: after a request of 100 bytes the sender would have 65,436 bytes of credit, a following request of 64 KiB may not start (rule above), and nothing more would be consumed. The same holds for a small response before one of 1 MiB. With this rule the full window is free again as soon as all earlier messages have been consumed, so every permitted message can start. The frame travels with the ACK or the answer.
- **New limits, bulk.** When a quarter of the window is consumed, and after every control message of 13.2. (After half of it the sender would have half a window on its way on average: 84 Mbit/s with 1 MiB and a round trip of 50 ms.)
- **A bulk window grows** to twice its size, up to 1 MiB, when half of it was used up in less than two round trips: then the window is what limits the sender. It does not grow when the pool has no room for it.
- MAX_* frames are retransmitted when lost. **A receiver answers a PING with its limits computed anew at that moment (`consumed + window`, for the session and for each open stream), not with a repetition of the last values it sent.** For bulk, `window` is the part for which memory is reserved. A blocked sender with nothing in flight sends a PING per PTO, so a lost limit cannot stall a session for ever.
- **On a bulk stream, a MAX_STREAM_DATA with a higher limit than before is progress** for the 30 s limit of its sender (11.2). A repeated limit is not: it can be the answer to a PING, which says nothing about the user of the stream.

**Send side at the responder.** The send pool is 4 MiB:

| Part | Size | One peer may hold |
|---|---|---|
| Small answers, up to 4 KiB | 1 MiB = 256 pieces of 4 KiB | **16 pieces**, over all its sessions |
| Larger answers and outgoing bulk data | 3 MiB | 1 MiB |

An outgoing transfer begins with 128 KiB. A sender keeps what is not acknowledged, so this memory limits what is on the way as the window does. When all of it is on the way it gets twice as much, up to 768 KiB for the peer (100 Mbit/s at 50 ms need 610 KiB), but only while no more than 2 MiB of the 3 are taken: the rest is for answers and for transfers that begin. `bulk-rate-limit` is one for all, so many transfers together need no more than one.

- The memory for an answer is reserved *before* the operation runs; without it the answer is BUSY and nothing is executed. The 16 pieces are for the 8 requests in progress of 12.4a and 8 more for BUSY and other short answers. If there is no piece even for BUSY, the request stays unconsumed in the receive memory until one is free, and the credit stops the peer.
- A piece is free again when the answer has been acknowledged or its stream has been reset.
- An answer or bulk stream that is blocked by the peer's credit and makes no progress for 30 s is ended with RESET_STREAM, and its memory is freed.
- **The pool holds no results for later.** Those of state-changing operations are in the idempotence table (12.5), which has its own memory, and stay available through RESULT.

### 11.6 Timers when idle

There is no keep-alive. While a request waits for its answer, its sender sends a PING every 15 s. An idle session ends after 120 s without a packet.

### 11.7 Close

CLOSE ends the session. The receiver answers nothing. Codes: 0 done, 1 FRAME_ERROR, 2 FLOW_ERROR, 3 LIMIT (6.4), 4 INTERNAL, 5 SHUTDOWN. CLOSE is sent at most once and never to a revoked peer.

## 12. Control RPC

### 12.1 What it replaces

Today's local protocol, `src/server/core/dns_control.c` and `tools/karictl.c`:
- Commands are text lines in a 1,024-byte buffer (`dns_control.c:146`). Rights are the `CTLP_*` bits (`dns_config_parser.h:641-651`, mapping in `control_command_perm()`, `dns_config_parser.c:8446`).
- `status`, `stats`, `observatory` and `obspage` answer `OK ` plus the raw memory of `karidns_status_t`, `karidns_stats_total_t` or `zone_observatory_snapshot_t` (`dns_wire.h:78-141`, `:875-906`): native integer sizes, padding and byte order, `time_t`, `bool`. karictl compares the size (`karictl.c:1594`), so different builds refuse each other.
- `ctl_send_all()` waits up to 3 s per step and 10 s per answer **on the control thread** (`dns_control.c:732-758`), which also runs the per-second zone work.
- `reload <zone>` of a database zone is already asynchronous (state PARKED, at most 32, `db-reload-timeout`).

None of this is suitable for a remote peer. Local `karictl` keeps its protocol. The functions that fill an answer are shared, so that both paths report the same values.

### 12.2 Envelope

One RPC stream carries one request and one response. Each is a 40-byte envelope followed by `body_len` bytes of TLVs, then FIN. Bytes after the last message make it invalid.

```
 0  1  kind          1 request, 2 response
 1  1  rpc_version   = 1
 2  2  op
 4  2  status        response only, else 0
 6  2  flags         0x0001 MORE: a further response follows on this stream (progress)
 8  4  body_len
12  4  deadline_ms   request: how long the client waits (1,000 to 600,000)
16 16  request_id    random, chosen by the client, echoed
32  8  reserved = 0
```

TLV: `tag (2) || length (4) || value`. If bit 15 of a tag is set, the receiver MUST understand it, else the status is BAD_REQUEST. Other unknown tags are skipped. A tag appears once unless its row says otherwise.

| Tag | Name | Value |
|---|---|---|
| 0x8001 | ZONE | name in presentation form, up to 1,004 bytes, checked by the shared name parser |
| 0x8002 | VIEW | text up to 63 |
| 0x8003 | OPTIONS | u32 bit set per operation |
| 0x8004 | IF_SERIAL | u32: act only if this is the served serial |
| 0x8005 | IF_INSTANCE | 16 bytes (12.5) |
| 0x8006 | CURSOR | opaque, up to 1,100 |
| 0x8007 | PATTERN | text up to 255 |
| 0x8008 | LIMIT | u32 |
| 0x8010 | QUERY_REQUEST_ID | 16 bytes: the earlier `request_id` queried by `RESULT` (request) |
| 0x8011 | INSTANCE_ID | 16 bytes: responder's random boot instance id in `HELLO` (response) |
| 0x8012 | NEW_PUBKEY | 2,592 bytes: ML-DSA-87 public key (`pk_new` in `KEY_ROTATE` request; `pk_next` in `HELLO` `NEXT_KEY` response) |
| 0x8013 | NEW_LOCATOR | 16 bytes: newly assigned locator (`KEY_ROTATE` response; `HELLO` `NEXT_KEY` response) |
| 0x8014 | SIG_OLD | 4,627 bytes: ML-DSA-87 signature by the old key (`KEY_ROTATE` request; `HELLO` `NEXT_KEY` response) |
| 0x8015 | SIG_NEW | 4,627 bytes: ML-DSA-87 signature by the new key (`KEY_ROTATE` request; `HELLO` `NEXT_KEY` response) |
| 0x8020 | FEED | the name of a feed, 1 to 63 characters (13.5) |
| 0x8021 | MANIFEST | 48 bytes: the id of a manifest |
| 0x8022 | WAIT | u32: milliseconds |
| 0x8023 | ZONES | entries, one after the other; their form depends on the operation |
| 0x8024 | BATCH | 48 bytes: the `object_id` of a batch |
| 0x8025 | BUCKETS | request: ids of buckets, 48 bytes each; answer: buckets, each with its length in front (13.5) |
| 0x8026 | ENTRIES | entries, one after the other (13.5) |
| 0x8027 | AGE | u32: seconds (13.5) |
| 0x8028 | TIMES | u64: the number of a list of ages, never 0 (13.5) |
| 0x0010 | TEXT | UTF-8 message for people |
| 0x0011 | DETAIL_CODE | text, a stable code (B4) |
| 0x0020 | NAMED_U64 | name length (1), name, u64; repeatable |
| 0x0021 | NAMED_I64 | the same with i64; repeatable |
| 0x0022 | NAMED_TEXT | name length (1), name, UTF-8; repeatable |
| 0x0023 | NAMED_BOOL | name length (1), name, u8; repeatable |
| 0x0030 | RECORD | nested TLVs, one level only; repeatable (a zone in OBSPAGE, a row of PLUGINS) |

Names of counters are the JSON keys that `karictl stats` prints today. A new counter is a new name, not a new format, and `call` turns the answer into JSON without a table of fields.

Limits, envelope included: request up to 64 KiB, response up to 1 MiB; 4,096 TLVs, nesting depth 1. Larger data uses pages (CURSOR) or a bulk stream.

### 12.3 Operations

| Op | Name | Right | Changes state | Today |
|---|---|---|---|---|
| 0x0001 | HELLO | any peer | no | new: versions, own rights, instance id, server time, NEXT_KEY |
| 0x0002 | RESULT | any peer | no | new: the outcome of an earlier request_id |
| 0x0101 | STATUS | read | no | `status` |
| 0x0102 | ZONESTATUS | read | no | `zonestatus` |
| 0x0103 | OBSERVATORY | read | no | `observatory <zone> [view]`: a zone is required |
| 0x0104 | STATS | read | no | `stats`; with a zone the RECORDs of OBSERVATORY |
| 0x0105 | OBSPAGE | read | no | `obspage` |
| 0x0106 | DBSTATUS | read | no | `dbstatus` |
| 0x0107 | STORE | read | no | `store` (reading forms) |
| 0x0108 | IPCSTATS | read | no | `ipcstats` |
| 0x0109 | PLUGINS | read | no | `plugins [zone [view]]` |
| 0x010a | REPLSTATUS | read | no | `replstatus`: the feeds that this server gives and takes |
| 0x0201 | RELOAD | reload | yes | `reload` |
| 0x0202 | RELOAD_ZONE | reload-zone | yes | `reload <zone> [view] [force]` |
| 0x0203 | RECONFIG | reconfig | yes | `reconfig` |
| 0x0204 | NOTIFY | notify | yes | `notify` |
| 0x0205 | RETRANSFER | retransfer | yes | `retransfer` |
| 0x0206 | ROLLBACK | rollback | yes | `rollback <zone> [view] [local]` |
| 0x0301 | KEY_ROTATE | any peer, own key | yes | new |
| 0x0302 | KEY_NEXT_ACK | any peer | yes | new |
| 0x0303 | ENROLL_CONFIRM | enrollment session, and nothing else there (9.2) | yes | new |
| 0x0401 | REPL_HEAD | bulk-get | no | new: has a feed changed? (13.5) |
| 0x0402 | REPL_CHANGES | bulk-get | no | new: what has changed in it |
| 0x0403 | REPL_PLAN | bulk-get | no | new: zones of it as one object |
| 0x0404 | REPL_BUCKETS | bulk-get | no | new: many buckets of a manifest in one answer |
| 0x0405 | REPL_EXPIRE | bulk-get | no | new: the zones that are older than their feed |
| 0x0400, 0x0406-0x04ff | reserved for bulk operations | bulk-* | | |

**What fits.** An answer is whole or TOO_LARGE. A RECORD of a zone has about 25 TLVs, and a message 4,096: a page of OBSPAGE has 128 zones at most, whatever LIMIT asks for. OBSERVATORY has 4 KiB, enough for a zone in about five views; for more the answer is TOO_LARGE with a TEXT that says to name a view. STATUS has 4 KiB: at most 2,300 octets from the Backend, and behind them the counters of `karidns-ctrl` (15).

**ZONESTATUS** has the numbers as NAMED_* and behind them, as TEXT, the lines of `karictl zonestatus`: rolled back, the settings of the primary, the refresh times, the last error, the plugin. A secondary also has `expired`: a zone that has expired must not look healthy to a program.

**REPLSTATUS** has one RECORD for each feed that is taken or given (NAMED_TEXT `side` = `take` or `give`, `view`, `feed`, `state` = `ok`, `behind`, `stale`, `no-list` or `refused`, `why`; NAMED_U64 `zones`, `missing`, `unavailable`, `refused`, `held`, `age` when it is known; `take`: NAMED_TEXT `upstream`, `first`, NAMED_I64 `expires`; `give`: NAMED_BOOL `relay`, NAMED_I64 `whole`), and behind them, as TEXT, the lines of `karictl replstatus`.

**Local only. No operation number exists for these, so they cannot be expressed on the wire:** `stop`, `trace` / `notrace`, `store compact | checkpoint | scrub`, `enroll`, `approve`, `cancel`, `peers`, `revoke`, `remove`, `rotate --server-key`, and the test-only commands (`evict`, `xfr-delay`, `xfr-fail`, `rcu-hold`). `reload -force` is also local only: it releases the zone store's guard against mass deletion.

A remote `reload` or `reconfig` reads the files on the server's disk. It carries no configuration data.

### 12.4 Rights

Each peer has a bit set over: `read`, `reload`, `reload-zone`, `reconfig`, `notify`, `retransfer`, `rollback`, `bulk-get`, and later `bulk-put`. The names follow `allow-commands` of `control-channel` where they exist.

Effective right = the peer's rights AND `permissions-ceiling` of `karidns.conf`. `karidns-ctrl` checks both. The **Backend checks the ceiling again** for every request on its own socket. A compromised `karidns-ctrl` is therefore still held to the ceiling, and never reaches a local-only command.

### 12.4a Budgets per peer

A right says what a peer may do, not how often. Per peer, over all its sessions:

| Limit | Value |
|---|---|
| Requests started | 50/s, burst 100 |
| Requests in progress | 8. **In progress** = from acceptance until the response has been acknowledged and its send memory freed, or its stream has been reset or has ended with the session. An operation that still runs then keeps counting until it ends |
| Streams per session | 16 RPC, 2 bulk (11.2). Above 8 requests in progress the streams are accepted, but answered with BUSY |
| Of these, waiting for the Backend | at most 8 of the 32 places of KCW1 (14.7) |
| RELOAD and RECONFIG in progress, **all peers together** | 1 |
| NEXT_KEY signatures | one pair per session (10.2) |

- A request above a limit is answered with BUSY and not executed, and BUSY is not stored in the table of 12.5. `call` waits and repeats it with the same request_id.
- **Sharing the 32 places of KCW1.** When a place becomes free, it goes to the waiting peer that holds the fewest; equal ones take turns. A peer waits here at most until its `deadline_ms`, then the answer is BUSY.
- A read-only peer can therefore load the Backend's control thread with at most 50 requests/s. The cost of one STATUS or OBSPAGE there is not measured.

### 12.5 Idempotence

- **Table.** Per peer the responder has 64 entries of 256 bytes for state-changing requests, in memory of their own, apart from the send pool (11.5): request_id (16), H(request) (48), op, state, status, times and flags (16), result (up to 176). An entry lives for 10 minutes after its operation ended.
- **Small results only.** The response to a state-changing operation is its status and at most 176 bytes of TLVs (`DETAIL_CODE`, a short `TEXT`, `NEW_LOCATOR` of `KEY_ROTATE`). **Only `TEXT` is ever truncated** (at a UTF-8 character boundary, *before the first response is sent*, so that a repeated response equals the first one); `NEW_LOCATOR` (22 bytes with TLV header) and `DETAIL_CODE` are never truncated. If the TLVs other than `TEXT` alone were longer than 176 bytes, which no operation of version 1 produces, those two are kept and the others are left out whole. The full text is in the server's log. Large answers exist only for reading operations, which are simply executed again.
- **Repeats.** A repeated request_id returns the stored response, or status IN_PROGRESS while the operation runs. The same id with another body is BAD_REQUEST.
- **Full table.** A new request takes the place of the oldest entry whose response **has been acknowledged**: the client has it and does not ask again. An entry that still runs, or whose response was not acknowledged, is never displaced before its 10 minutes are over. If all 64 are of that kind, the new request gets BUSY and is not executed.
- **What is guaranteed.** *A state-changing request whose response did not reach the client runs at most once within 10 minutes, in one instance of `karidns-ctrl`.* Not guaranteed: a repeat after 10 minutes, after an acknowledged response, or in another instance (IF_INSTANCE, below). A client MUST NOT repeat a request with the same id more than 10 minutes after it first sent it; it looks at the state first. RESULT for an id that is not in the table gives NOT_FOUND, which means "unknown", not "was not executed".
- The key is the peer, not the session, so a client may repeat after a new handshake.
- A restart of `karidns-ctrl` empties the table. Therefore HELLO returns a random `instance_id`. A client that repeats a request after an unclear failure MUST add IF_INSTANCE. If the instance differs, the answer is INSTANCE_CHANGED, nothing is executed, and the client looks at the state first.
- All operations of version 1 are harmless when repeated. A second `rollback` is refused, because the first one consumed the previous version (`dns_snapshot_rcu.c`). IF_SERIAL makes this explicit.

### 12.6 Status codes

0 OK, 1 IN_PROGRESS, 2 DENIED, 3 UNKNOWN_OP, 4 BAD_REQUEST, 5 NOT_FOUND, 6 AMBIGUOUS_VIEW, 7 PRECONDITION, 8 BUSY, 9 TIMEOUT (outcome unknown), 10 FAILED, 11 INSTANCE_CHANGED, 12 BACKEND_DOWN, 13 POSTPONED, 14 TOO_LARGE.

DENIED and UNKNOWN_OP are answers inside an authenticated session. R1 is not concerned.

Every state-changing request is logged by the server at NOTICE with peer, operation, zone and result.

### 12.7 `karidns-ctrl call`

```
karidns-ctrl call --server NAME [--timeout SEC] < requests.jsonl > responses.jsonl
{"id":"1","op":"reload-zone","zone":"example.test","view":"internal"}
{"id":"1","op":"reload-zone","status":"ok","request_id":"9f...","instance":"41...","text":"reloaded"}
```

The complete contract (every field, status and exit code) is in [karidns-ctrl.md](karidns-ctrl.md).

- One JSON object per line. All lines of one run share one session, in parallel up to the limits of 12.4a. **A caller should send its requests for a server in one run**: a handshake costs each side about 2.2 ms of CPU, and a peer gets one handshake per second (burst 4).
- No key, code or secret appears in argv or in the output.
- Exit codes: 0 all answered OK, 1 at least one answer is not OK, 2 usage or local error, 9 no answer (as `dag`).
- The client connects its UDP socket before `cap_enter()` and then uses `send()` without an address, which capability mode allows. It needs no helper.
- `--timeout` is the total time, including the wait for the lock of 7.1.
- What the client knows about a server (address, public key, locator) is its *profile*. It is a file in the client's state directory, or comes and goes over two descriptors (`--profile-fd`, `--profile-out-fd`) for a caller that keeps the profiles of its users elsewhere. A profile holds no private key, but it holds what the datagram tag is made of (6.6), so it is confidential.
- **NEXT_KEY (10.2) and a profile over descriptors.** The client MUST have stored the new key before it confirms, and cannot know whether its caller has. So one run hands the profile out with the new key in it and does not confirm; a later run that gets this profile confirms, and only if the server still offers exactly this key: KEY_NEXT_ACK names no key.
- Other forms: `keygen` (9.4), `enroll` (9.2), `rotate` (10.1), `reset-clock` (10.4), `--self-test` (14.8).
- The client commands also run on Linux. There the program does not enter a sandbox after `connect()`; it says so in its manual.

## 13. Bulk transfer

### 13.1 Model

A bulk stream moves one **object**: bytes with a type, a length and a hash. The transport knows nothing about zones. Version 1 registers no object type for users. One test type (0xFF00) exists in test builds, so that the code is exercised.

### 13.2 Messages on a bulk stream

Each message is `type (1) || reserved (3) || length (4) || body`.

| Type | Name | Body |
|---|---|---|
| 1 | BULK_GET | object_type (2), reserved (2), max_chunk (4), object_id (48), start_chunk (8) = 64 |
| 2 | BULK_PUT | object_type (2), hash_alg (1), flags (1), chunk_size (4), total_len (8), object_id (48), object_hash (48), chunk_root (48) = 160 |
| 3 | BULK_HEADER | transfer_id (16), object_type (2), hash_alg (1) = 1 SHA-384, flags (1), chunk_size (4), total_len (8), object_hash (48), chunk_root (48), start_chunk (8) = 136 |
| 4 | BULK_CHUNK | index (8), chunk_hash (48), data |
| 5 | BULK_END | end (1): 0 COMPLETE, 1 PARTIAL, 2 ABORTED; reserved (1); status (2, codes of 12.6); next_chunk (8) = 12 |
| 6 | BULK_NACK | n (2), n x index (8), n at most 256 |
| 7 | BULK_DONE | status (2), object_hash as computed by the receiver (48) |
| 8 | BULK_EXT | ext_type (2), data: ignored if unknown; for later use, e.g. an origin signature |
| 9 | **BULK_ACCEPT** | status (2), reserved (2), chunk_size (4), start_chunk (8) = 16 |

**Get:** the receiver of the object opens the stream with BULK_GET. The sender answers BULK_HEADER, chunks and BULK_END, or only BULK_END with ABORTED and a status (NOT_FOUND, DENIED, BUSY, TOO_LARGE).

**Put:** the sender opens the stream with BULK_PUT. The receiver answers **BULK_ACCEPT**: OK with the first chunk that it needs, or a refusal. The sender MUST NOT send BULK_HEADER or data before that. Then BULK_HEADER with the same values and this `start_chunk`, chunks, BULK_END. Status TOO_LARGE has two meanings, told apart by `chunk_size` in BULK_ACCEPT:
- **not 0:** only the chunks are too large. The value is the largest chunk_size that the receiver accepts, and the sender may start again with one of at most this size (which gives another chunk_root);
- **0:** `total_len` is above the receiver's limit for this type. A smaller chunk_size does not help, and the sender MUST NOT try again with one.

If both are too large, `chunk_size` is 0. With any other refusal it is 0 as well and has no meaning.

In both directions the receiver ends with BULK_DONE after COMPLETE.

### 13.3 Rules

- `chunk_size` is a power of two from 16 KiB to 1 MiB, default 64 KiB, and at most the receiver's `max_chunk`. All chunks but the last have this size. `total_len` is at most 2^40 and at most the receiver's limit for the type.
- `chunk_hash = H("KDCTL-v1 chunk" || u64 index || data)`. `chunk_root = H("KDCTL-v1 root" || all chunk hashes in order)`. `object_hash = H(object bytes)`.
- **Verification buffer.** A receiver reserves a buffer of chunk_size + 64 bytes (message header 8, index 8, chunk hash 48) for each incoming transfer, *beside* the stream window (11.5), before it sends BULK_GET or BULK_ACCEPT. Chunk bytes that have arrived in order move from the window into this buffer at once and count as consumed, so the window opens again while the chunk is still incomplete. The window size therefore never depends on the chunk size, and a 1 MiB chunk passes through a 128 KiB window without a deadlock. For BULK_GET the buffer is sized by `max_chunk`; a BULK_HEADER with a larger chunk_size ends the transfer.
- The receiver checks each chunk hash when the buffer holds the chunk, chunk_root and object_hash at the end, and only then hands the object over. A chunk that fails is requested again with BULK_NACK, at most 3 times; then BULK_DONE with an error.
- **The sender enforces the limits on repeats too**, because one BULK_NACK of 2 KB can ask for up to 256 MiB:
  - at most 3 repeats of one chunk;
  - at most **4 MiB** of requested and not yet repeated data per transfer (4 chunks of 1 MiB, 64 of 64 KiB, 256 of 16 KiB), which the receiver MUST NOT exceed;
  - at most 1,024 different chunks repeated in one transfer.

  A NACK beyond any of these, for a chunk that was not sent, or for the same chunk twice while it is waiting, ends the transfer with BULK_END (ABORTED, FAILED), also after an earlier COMPLETE.
- **Endings.** COMPLETE: everything from `start_chunk` to the last chunk has been sent, and `next_chunk` is the number of chunks of the object; the sender stays ready for NACKs until BULK_DONE. PARTIAL: a planned stop before the end; `next_chunk` is the first one not sent; the transfer can be resumed. ABORTED: an error, with its status. The end of a stream without BULK_END counts as ABORTED. **Only COMPLETE, followed by the successful checks above, can make an object valid.** COMPLETE with a chunk missing is answered with NACK. If the missing chunk was never sent, this NACK falls under the rule above ("a chunk that was not sent"), and **the transfer ends in ABORTED** in spite of the earlier COMPLETE: the sender's COMPLETE was false, and repeating cannot heal that. The receiver keeps what it has verified and may resume (13.4).
- AEAD already protects the data in transit. The hashes find errors in memory and storage at either end, allow a safe resume, and give objects a content id.
- Object identity across a relay is the hash. The consumer decides whether it wants a given object_id. This layer never decides that.

### 13.4 Resume

After a lost session, a rekey or a restart:
- **Get:** the receiver sends BULK_GET with the same object_id and `start_chunk` = its first missing chunk.
- **Put:** the sender sends the same BULK_PUT again. The receiver compares object_id, object_hash, chunk_root, chunk_size and total_len with what it has kept, and puts its first missing chunk into BULK_ACCEPT, or 0 if anything differs or nothing was kept.

The BULK_HEADER of a resumed transfer MUST have the same object_hash, chunk_root, chunk_size and total_len; else the receiver discards what it has and the transfer starts at chunk 0. Chunk hashes of the kept part are kept as well, or computed again from the stored data, because chunk_root covers all of them. **Reading a large kept part back can take longer than the 30 s of 11.2.** Every chunk that the receiver has read back is progress on its own side. For the sender, the receiver raises the limit of the stream by one byte with MAX_STREAM_DATA about every 10 s while this work lasts (11.5); the limit of the session, which the memory stands for, stays as it is. Before a planned rekey the sender ends at a chunk boundary with BULK_END (PARTIAL).

### 13.5 Feeds, and what is reserved

A server gives zones to other servers as **feeds** (docs/krs1-spec.md). A peer asks for them with REPL_HEAD, REPL_CHANGES and REPL_PLAN, and fetches the objects with BULK_GET; it needs the right `bulk-get` for both. `karidns-ctrl` answers these operations itself. A feed that does not exist and one that the peer may not have get the same answer, NOT_FOUND, and so does every request to a server that has no feed. Every request has FEED; the other TLVs are:

| Operation | Request | Answer |
|---|---|---|
| REPL_HEAD | MANIFEST: the one that the peer has processed, if any; WAIT: at most 60,000, else 0 | MANIFEST: the present one; missing while the feed has had no whole set. With it AGE, TIMES when there is a list, and WAIT: the milliseconds that the question has waited, rounded down, missing: 0 (see "The age"). It comes at once when it is another one than in the request, else after WAIT |
| REPL_CHANGES | MANIFEST | MANIFEST: the one that these changes lead to; ZONES: the changes, in their order. When that is the present one: AGE and TIMES, as with REPL_HEAD; else AGE: the time since that manifest was last known to be the present one, and LEFT: the number of the changes that come behind it, at least 1. PRECONDITION: the server does not know any more what has changed since then, or this manifest is older than the time of the peer in the feed, or the changes to the next manifest alone have no room in an answer, and the peer compares root and buckets |
| REPL_PLAN | ZONES: 1 to 500 | BATCH and ZONES: what is in it. Without them no zone of the plan is there any more, or none can be read now |
| REPL_BUCKETS | BUCKETS: 1 to 128 ids, each once, else BAD_REQUEST | BUCKETS: for each id, in the same order, length (4) and that many octets of KRM1. It ends where the next one has no room in 64 KiB: the peer asks for the others again. Length 0: this one is not in the present manifest of the feed, nor in the one that the peer fetches, or is too long for an answer, and BULK_GET says which |
| REPL_EXPIRE | TIMES: the number of the list, as REPL_HEAD said it; CURSOR: the last name of the page before, none: from the beginning | TIMES: the same number; ENTRIES: for each zone name, age (4), in the order of KRM1, 64 KiB at most; CURSOR: the last name of this page, only when there are more. PRECONDITION: this list is no longer kept, and the peer goes on with what its next REPL_HEAD says. The server keeps the present list, one that is not the present one any more for 30 s, and one of which a page was asked for 60 s from then on; less only when all that it keeps has more than it has room for, and then the ones that nobody reads go first |

- **An entry of ZONES** begins with the name of the zone, in wire form and lower case (docs/krs1-spec.md 8.1). REPL_CHANGES: state (1), as in KRM1, or 2: the zone has left the feed; and only with state 0 serial (4), size (8), content id (48). REPL_PLAN, request: the content id that is wanted (48), the one that the peer has, or zeros (48); in the order of KRM1 and each name once, else BAD_REQUEST. REPL_PLAN, answer: the content id that the zone has in the batch (48), and the age of this version (4), 0xffffffff: not known.
- **An answer can be a part.** REPL_CHANGES has at most 64 KiB and ends at a manifest: the peer takes that one and asks again from there (see "Changes are steps"). A batch has streams of 16 MiB at most, and a zone with a stream above 1 MiB is a batch of its own; what is left out is asked for again.
- **A zone that no batch can hold** (512 MiB as it is packed) is unavailable in the manifests from then on, until it has another version. A plan that finds no room in the spool is answered with BUSY.
- **A zone in a batch is the one of now**, which can be another one than the one that was wanted: a zone that changes all the time would never arrive otherwise. The answer and the batch say its id. A manifest with this id follows. What the peer says that it wants decides nothing, and what it has only whether a zone comes as a difference: two plans with the same names, and the same zones as differences, are one.
- **Only a manifest says that a zone has gone.** A zone that a plan leaves out, or that is broken in a batch, could not be read, did not fit or has gone: the peer keeps what it has and compares with the manifest.
- **Who can fetch a batch:** a peer that was in the feed when it was made, or whose own plan was answered with it, as long as every zone in it is in this feed. Everybody else gets NOT_FOUND, also with the right id.
- **The age.** A zone expires at the server that holds it, when the server where it begins, its primary, was not heard of for the SOA EXPIRE. (Each server holds that time to its own limits, as for a secondary zone: KariDNS uses at least REFRESH + RETRY after their minimum, 300 s + 500 s by default. The age itself has no such limit.) So a feed says how long ago that was, and a server that gives on what it took adds what has passed at it. AGE is the time since the zones of this manifest were last known to be the present ones. **Only a feed whose zones all begin at this server has the age 0**, which is also what a missing AGE means; every other one says 1 at least. Seconds, rounded up, by a clock that nobody sets, made anew for each answer; no server ever says a time of day. An age that does not fit is 0xfffffffe, and stays that. 0xffffffff is not sent here, and an answer with it confirms nothing.
- **What a receiver does with it.** The time of a version is `when REPL_HEAD was asked + WAIT of the answer - AGE`: so neither the way of the answer makes a zone younger, nor a question that waited for 30 s makes it older. A later answer about the same version never makes it earlier. A new version brings its own time with it, which can be earlier than that of the version before; it is never "now", because a server can give on what it got long ago. So nothing is confirmed by a manifest or a zone that arrives, only by an answer to REPL_HEAD, or to REPL_CHANGES at its end.
- **Zones that are older than their feed** are in a list, and TIMES is its number, which is another one when a zone came into the list or left it, or was confirmed again: with the next manifest, and once a minute at most while the manifest stays the same; without TIMES there is no list. **An AGE goes out only when every zone that is older than it is in the list**; until then the one before stands, and gets older. It names a zone of a relay whose version was confirmed earlier than the manifest, and a zone that came by AXFR or IXFR when its age was more than 0 at its last refresh, its last refresh failed, it is late (60 s after it was due), or another version of it has been waiting here for 30 s. Until one of these is so, the zone counts as a healthy one and has the age of the feed, also when its primary has ended and the refresh still waits for its turn. So a server behind can count from a moment that is up to one REFRESH and 60 s after the last confirmation of the first secondary, and that happens once for the whole chain: every other server gives on what it was told. The age of such a zone is what the EXPIRE option (RFC 7314) of its primary has left of the SOA EXPIRE. All pages of a list have one number, and the ages in them are those of the moment of the answer. A receiver that sees a new number fetches the list before it takes the AGE for any zone; when it cannot be had, nothing is confirmed. The list has only zones of the manifest that this peer may see, and never one that is unavailable.
- **The age of a zone in a batch.** The server that begins to give a zone to `karidns-ctrl` says how old this version is (14.10), and `karidns-ctrl` keeps that as a moment and makes the age anew for each answer: a batch can lie in the spool for a while. A batch that was made for another feed has the ages 0xffffffff, because the same version can come from another server there. The version can be newer than the manifest that the peer has, and older than its feed, because it came by AXFR from a server that was behind; the list that the peer has says nothing about it. So the peer takes the age that comes with the zone, counted from the moment when it asked for the plan, but never a later moment than the one up to which the manifest in force goes (T, see below): a zone that is known to be younger than its manifest would keep out every other manifest after a start, when the newest zone is all that the receiver has to compare with. The next FRESH says how young it is. What the manifest and its list say counts too, but only for the version that this manifest names. When the server does not know the age, a version of another manifest is not taken, unless all zones of the feed begin at the server.
- **Changes are steps.** The peer takes every answer to REPL_CHANGES to the manifest at which it ends, whether that is the one that REPL_HEAD has named, one before it or one after it, and goes on from there at once while there is LEFT. By itself a step confirms nothing: what the receiver knows to be confirmed stays. A step forward in the changes of one server is not older than what was there, with one exception: a feed can be again as it was before (E, F, E). An upstream that has not heard of the way back finds the first E in its changes, and they lead from there through every list that came after it, to zones that go and come back. So the receiver does not take a step with LEFT whose age is not known, or that is not later for certain: with a manifest in force that came from this upstream, or that this one has called its present one, a step whose moment is before T - 3 s (T: see "Which manifest may be taken"); with one from another upstream, any step that is not later than T + 3 s. It fetches the present manifest whole then. The server looks for the manifest of the peer from its newest one back, so the way is the shortest that it knows. An answer that ends at the present manifest has AGE and TIMES of the same moment as that manifest, and the receiver treats it as an answer to REPL_HEAD with WAIT 0: with the rule below, and it confirms. In an answer with LEFT the AGE is that of the manifest to which it leads, and not that of the present one: at the server where the zones begin, the time since the first change that came after it; at a relay, since the last confirmation before that change. With the age of the present one a receiver would believe that it is as far as the feed, and refuse every other upstream when this one is gone, while changes are still missing. An answer with LEFT whose end the receiver does not know, because no REPL_HEAD that was asked later has named one, is followed by one more REPL_HEAD beside the steps. So a feed can change as often as a question and its answer take, or more often, and is confirmed all the same. While a receiver does not reach the end it says so, and how many changes are left (14.11).
- **A manifest that is fetched whole is kept.** The way by root and buckets is for a peer that has no manifest, that has one that the server does not know any more, or when the changes to the next one are more than 64 KiB. The feed goes on meanwhile. So the server notes which manifest it has named to such a peer, or of which it has given it the root, and keeps the root and those buckets of it that change afterwards, for this peer only: 10 s until the peer asks for the first part, and 60 s from each question to the next, or until it asks REPL_HEAD with a manifest from which it can go on by changes. Buckets of a feed that has its buckets in files are kept in files, the others in memory, 64 MiB for all feeds; without room they are not kept, and the peer hears that they are not there. While all peers go on by changes nothing is kept.
- **Which manifest may be taken.** T is the moment when the manifest in force at the receiver was confirmed, or the moment `asked - AGE` of the answer that led to it when that is later: a step can be newer than all that was confirmed, and an upstream with a state between the two would bring back an older one. This is for the comparison only; zones expire by what was confirmed. `karidns-ctrl` compares also with the age in STATE, which has the same moment (14.11), so it holds when only `karidns-ctrl` starts again. With a zone store that holds after a start of the whole server as well: the record of the feed there has the same moment, and the first 8 octets of the id of the manifest in force, from the moment on when that comes into force. And a zone that was in another feed before that start counts with the time that it has from there: an upstream whose list is older than that is refused until it has gone on. The 3 s are there because ages are rounded and the way takes a moment: from one server to the next an age gets at most 1 s older, and half a round trip. So a relay of the first server is never refused for that, and neither is one behind another relay; behind three it can be. The rule holds for a root, for an answer to REPL_CHANGES that ends at the present manifest, and after a new connection or a start:
  - one of a server with an AGE of 0: always, because the zones begin there;
  - another one of the upstream in use: when it was confirmed at T - 3 s or later, or at most 3 s before what this upstream itself has said: one that was taken by one of the next three rules may stay behind T, and only must not go back. An upstream can have an older state than before, when it was started again without its store or got it from a server that is behind;
  - another one of an upstream that is not in use: when it was confirmed later than T + 3 s; when the receiver has zones and no manifest, after a start, at T - 3 s or later;
  - another one of such an upstream that was confirmed between T - 3 s and T + 3 s, where the moments do not say which of the two is the later one: when its changes say it. The receiver asks it REPL_CHANGES from the manifest in force, and takes the answer when it leads to another one. With PRECONDITION it is not taken. Further back than T - 3 s nobody is asked, because a feed can be again as it was before;
  - the end of the way, from whichever upstream and with whatever age: when the manifest in force came as a step with LEFT, and the upstream has just the manifest that a REPL_HEAD has named and that is later than this step, because that REPL_HEAD was asked after the step had come, or its moment is more than 3 s later than that of the step. That ends as soon as another manifest comes into force or the one of the step is the present one: the same manifest can come again much later, and with another end. A relay takes several changes at once and may never have had the manifest of the step, so its changes cannot say this;
  - the same one: it can bring nothing back. After a start of the whole server too, when no manifest is in force yet: then it is the one whose id begins as the record of the feed says. So a server that starts again beside a first server that has gone gets what it lacks from another upstream, also from one that has heard of the first one before it did. An upstream that comes earlier in the order is used again for it when it was confirmed at T - 120 s or later.

  So no older state is ever taken, whatever a server has. What remains: the first server has gone for good within 3 s after a change, another upstream has that change and not the manifest that is here, and this server has not been told where the steps end. Then it keeps what it has until that upstream hears of the feed again, or the zones expire. With a manifest of a server that is not the first one single zones can go back too, when they came from the first one and are newer than the manifest here: at most by what that upstream is behind.
- **A first server that has stood still** calls its old manifest the present one until it has read what its zones have done meanwhile. The next REPL_HEAD puts that right; only when this server ends before that, the time in which it stood still stays in the ages.
- **An answer is no confirmation.** When the moment that the upstream in use says has not gone on for 120 s, it has lost the server where the zones begin, or a server between them has. It answers and gives its list all the same. The receiver asks all others then, once a minute, and uses the first one with an AGE of 0 or a moment later than T + 3 s, also for the same manifest. The one that was left is not used again before its own moment has gone on. When there is no better one everything stays as it is: servers that take from each other, or that have all lost the same one, never go round, and their zones expire.
- **A relay** gives every name of the manifest that it has in force itself: with the id of the version that it holds when that is the one of its manifest, else as unavailable. An older version is never given: a server that is ahead would go back to it. It says its list when every zone of a new manifest is there, or 5 s after the manifest came into force. Before one came into force it answers without a MANIFEST, and so it does while the manifest names zones and it has none of them, so that its peers go on to their next upstream. A manifest without any zone is as right as every other one: the last zone has left the feed. A zone that is unavailable is confirmed by nobody: whoever has it goes on with it until it expires.
- **REPL_BUCKETS is BULK_GET for many buckets:** the same peers may ask for the same buckets, those of the present manifest. A bucket has an object of its own otherwise, which takes two round trips, and a feed of 10,000 zones has 1,024 of them.
- **While the next manifest is made** a bucket gets BUSY, also with REPL_BUCKETS, and a plan waits: no answer has one zone of the old manifest and another one of the new one.
- **Limits per peer:** a REPL_HEAD for the same feed takes the place of the one before; 6 can wait; one REPL_PLAN at a time, until its batch is there or was given up; two REPL_BUCKETS, of which the server answers one in a turn, over all peers; two transfers of these objects at a time over all sessions, whose batches have 512 MiB together at most. A root or a bucket that was not read to its end keeps its place for a second more, because it was packed and hashed for nothing; so a peer whose line broke goes on at once with its other place. Above that: BUSY, and the peer asks again after a second or later.

| Object type | Name | `object_id` | Content |
|---|---|---|---|
| 0x0001 | ROOT | the id of the manifest | the root of KRM1 |
| 0x0002 | BUCKET | the id of the bucket | a bucket of KRM1 |
| 0x0003 | BATCH | SHA-384 of the content | zones, one after the other |

- **Object:** `"KRO1" || type (2) || codec (1) || reserved (1) || content`. Codec 0: the content as it is, 1: as one zlib stream (RFC 1950). A batch has always codec 1. The chunks of a batch have 64 KiB, so a peer that takes only smaller ones gets TOO_LARGE.
- **A zone in a batch:** `name || kind (1) || reserved (3)`, then pieces `length (4) || octets`, then `0 (4) || state (1) || reserved (3) || size (8) || content id (48)`. Kind 0 is a KRS1 stream; kind 1 is a KRD1 difference (docs/krs1-spec.md 7) from the version that the plan says the peer has. It is given only when the server has it, and the peer that gets one that does not fit asks again without naming a version. The size is that of the octets that were sent, with kind 1 those of the difference, 1 MiB at most; the content id is that of the new version in both cases. With state 1 the zone could not be read to its end: size and id are zeros, and the peer throws the pieces away.
- **The peer believes nothing:** it computes the id of every root, bucket, batch and zone.
- An object can be fetched by the peers of the feeds that it belongs to. A peer that is taken out of a feed gets nothing more of it, also not the rest of a transfer.

Reserved now so that they need no wire change: operations 0x0400 and 0x0406-0x04ff, object types 0x0004-0x00ff, rights `bulk-get` / `bulk-put`, BULK_EXT, resumable transfers in both directions, streams that the responder opens, and a relay server that is initiator and responder at once (section 14.7).

## 14. Architecture

### 14.1 Processes

```
manager (root) -- creates UDP sockets, admin socket, pipes; starts and restarts
  |-- Backend (capability mode)      <== KCW1, KCR1: two pipes each, one for each direction ==>  karidns-ctrl serve
  |-- routers, broker, dbloader ...
  |-- karidns-ctrl serve   user karidns-ctrl      capability mode; keys, parsing, sessions
  |        || a pipe for the records, a second one for the answers to FLUSH
  `-- karidns-ctrl-tx      user karidns-ctrl-tx   egress helper: chroot to an empty directory,
                                                  no keys; sends datagrams it is given
```

Both are children of the manager, each with its own binary, its own `fork` + `exec` and **its own UID**. libcrypto with PQ is linked by `karidns-ctrl` only; `karidns-ctrl-tx` links no cryptographic library.

### 14.2 Egress helper

 In capability mode `sendto()` / `sendmsg()` with a destination fails with ECAPMODE (`sys/kern/uipc_syscalls.c`; releng/15.1 lines 673-680, releng/14.4 lines 683-690). `connect()` is refused too (lines 481-485). A responder on an unconnected socket cannot answer.

**Isolation.** The helper is outside capability mode, so its limits have to come from elsewhere. If it had the UID of the protocol process, it could simply open `server.key`, `peers` and `replay`; lower resource limits do not prevent that. Therefore:
- The manager starts it directly. It is not a child of `karidns-ctrl`.
- It begins as root and, before it reads any input: `closefrom()` above its descriptors, `chroot("/var/empty")` and `chdir("/")`, drops all groups, sets its GID and UID to `karidns-ctrl-tx`, and sets `RLIMIT_NOFILE`, `RLIMIT_NPROC` and `RLIMIT_CORE` to the minimum. It exits if any step fails, or if it can become root again.
- The UID MUST differ from those of `karidns-ctrl`, the Backend and the DB loader. The manager and `karicheck` check this. The state directory is 0700 and owned by `karidns-ctrl`, and it is not reachable from the `chroot`.
- Its descriptors: the UDP socket(s) with `CAP_SEND | CAP_CONNECT | CAP_EVENT`, the read end of the record pipe (`CAP_READ | CAP_EVENT`), the write end of the flush pipe (`CAP_WRITE`), a pipe from the manager for `allow-from` and rates, and the log pipe.

**Records.** The protocol process writes them to the record pipe, one after the other. A pipe keeps no boundaries, so the header has the length:

```
 0   1  kind       0 SEND, 1 FLUSH
 1   1  sock       index of the UDP socket, 0 to 7: the one that the client's datagram arrived on
 2   1  family     4 or 6: that of the socket
 3   1  reserved = 0
 4   2  port
 6   2  length     of the payload: 33 to 1,200 for SEND, 0 for FLUSH
 8  16  address    IPv4 in the first 4 bytes, the rest zero
24   n  payload
```

- FLUSH: the helper writes one byte to the flush pipe when every earlier record has been sent or dropped (used by 10.3). There is one FLUSH at a time; any other byte on the flush pipe ends the pair.
- While the pipe has no room, no datagram of a session is made: one that is made and then dropped would count as lost on the way, and halve the window. The writer goes on when the pipe can be written. A datagram that is made all the same, an answer to a handshake, is dropped then, and the other side asks again. A write can also take a part of a record, because a record is longer than `PIPE_BUF`. The writer then finishes this record before anything else, and drops new datagrams until it is out.
- A header that is not valid ends the helper: there is no place at which the stream could be picked up again.
- A send that gives EAGAIN is dropped as well.

**Independent guards.** The helper does not trust the protocol process. It checks each SEND itself and drops and counts what fails:

| Guard | Rule |
|---|---|
| Length | payload 33 to 1,200 bytes |
| Type | first byte 2, 3 or 5, the types a responder may send; second byte 1 |
| Destination | port not 0; family of the socket; inside `allow-from` if configured; never the unspecified address, 0.0.0.0/8, 224.0.0.0/4, 240.0.0.0/4 (with 255.255.255.255), ff00::/8, fe80::/10 (a record has no scope id) or an IPv4-mapped address. `SO_BROADCAST` is never set, so the kernel refuses the broadcast addresses of local networks |
| Rate, types 2 and 5 | 160 datagrams/s, burst 160 (20 answers/s of 8.3, at most 8 datagrams each) |
| Rate, all | bytes: `bulk-rate-limit` + 10 %; datagrams: **the larger of 20,000/s and 1.5 x `bulk-rate-limit` / 9,600 bit** |

`allow-from` and the rates come from the manager, at start and after a reload, never from the protocol process.

**The datagram ceiling follows the configuration.** 20,000 datagrams of 1,200 bytes are 192 Mbit/s. As a fixed ceiling this would silently cut a higher `bulk-rate-limit`. The manager therefore computes both rates from the same value: 9,600 bits are one full datagram, and the factor 1.5 leaves room for one ACK per two datagrams received at the same rate. Up to 128 Mbit/s, so also with the default of 100, the ceiling is 20,000/s; at 1 Gbit/s it is 156,250/s. When a reload raises the limit the helper gets it first; when it lowers it, the protocol process does. The pacing of 11.4 is thus always the tighter limit for bulk data, and a drop at this guard means a defect: it is counted and logged as WARNING.

**The shared socket.** A send with a destination needs `CAP_CONNECT` as well as `CAP_SEND`, and the same right permits `connect()`. Both processes have descriptors of *one* socket. A compromised helper could connect it to some address. The kernel would then no longer find a socket for datagrams from anyone else and **would answer them with ICMP port unreachable** (`udp_usrreq.c`): a denial of service and a violation of R1 at once. **A second `connect()` with AF_UNSPEC makes it worse, not better:** `in_pcbdisconnect()` takes the socket out of the lookup hash and clears its local address, so it receives nothing any more, while `getpeername()` says ENOTCONN as on a healthy socket. The right cannot be withheld, so the state is watched:
- The protocol process checks each UDP socket once per second and before each HS2 or EN2, with **two calls: `getpeername()` MUST fail with ENOTCONN, and `getsockname()` MUST return exactly the address and port that the manager bound.** Anything else: CRIT, and exit with a code of its own.
- **The socket is never repaired, it is replaced.** `connect()` with AF_UNSPEC MUST NOT be used for this. The state belongs to the socket and not to the process, so the manager ends the helper too, binds a **new** socket with `SO_REUSEPORT`, closes every descriptor of the old one, and starts the pair with the new one. The new one can be bound before the old one is closed, so the port is never closed. The two checks decide whether a socket has to be replaced, never whether a second `bind()` succeeds: beside a socket with `SO_REUSEPORT` it succeeds although that socket is sound. If the address is in use, another user has taken the port: CRIT, and the next try after the restart delay, never another address.
- This cannot be seen on a socket that is bound to a wildcard address, whose local address is the unspecified one before and after. Therefore wildcard addresses are refused (14.9).
- The manager makes the same two checks before every start of the pair.
- From the `connect()` until the new socket is bound, others can get ICMP answers or lose datagrams. See 16.3.

If either process ends, the other one ends too, and the manager restarts the pair: the helper reads the end of the record pipe, the protocol process sees the end of the flush pipe, or EPIPE when it writes. This works also when the manager is slow or stopped, and it needs every other copy of these ends to be closed: the manager closes its own as soon as both processes run, and no other process keeps one.

This is the Backend/router pattern of 0.7 (`udp-receive backend`) on a small scale. Considered and not chosen: one connected socket per session, passed from the manager (more descriptors, root code in the path of every handshake), and leaving the protocol process outside capability mode (gives up the sandbox).

### 14.3 Start and descriptors

1. The manager, as root, before the forks: binds the UDP sockets, sets `IP_DONTFRAG`, buffer sizes and non-blocking mode; creates the admin socket, the one-way control pair to the Backend, and the pipe on which the Backend says that it has taken a new configuration (14.9). The pipes of KCW1, those between the two processes and the configuration pipes are made for **every start** of the pair.
2. For each of the two processes `fork`, then in the child: signals, `/dev/null`, log pipe on 2, descriptors from 3 up, `closefrom()`, the rights of every descriptor, `nice`, checked binary opened and run by descriptor: the steps of `dns_child_sup.c`. The rights are limited **before** the `exec`, so no mistake at the start of a program can skip them. The user change of `karidns-ctrl` comes before `exec`, that of the helper after it, because `chroot` needs root and the binary must be loaded first.
3. `karidns-ctrl serve` opens its state directory (0700, own user), checks OpenSSL (14.8), loads the keys, warms up (RNG, all fetches, `gmtime_r()`, `strerror()` (both needed)), limits every descriptor, calls `cap_enter()`, and reports ready.

| Descriptor (protocol process) | Rights |
|---|---|
| UDP socket(s) | CAP_RECV, CAP_EVENT, CAP_GETPEERNAME, CAP_GETSOCKNAME (both for the check of 14.2) |
| configuration pipe from the manager (read end) | CAP_READ, CAP_EVENT. Carries the ceiling, `allow-from` and `bulk-rate-limit`, at start and after each reload, as complete, length-prefixed sets: a new set replaces the old one as a whole. One way; the helper has its own pipe (14.2) |
| record pipe to the helper (write end) | CAP_WRITE, CAP_EVENT |
| flush pipe from the helper (read end) | CAP_READ, CAP_EVENT |
| admin listen socket | CAP_ACCEPT, CAP_EVENT, and what an accepted socket takes over from it: CAP_READ, CAP_WRITE, CAP_GETSOCKOPT (`getpeereid`); accepted: CAP_READ, CAP_WRITE, CAP_EVENT, CAP_GETSOCKOPT |
| KCW1, requests (write end) | CAP_WRITE, CAP_EVENT |
| KCW1, answers (read end) | CAP_READ, CAP_EVENT |
| KCR1, zones of the feeds (read end) | CAP_READ, CAP_EVENT |
| KCR1, requests for them (write end) | CAP_WRITE, CAP_EVENT |
| KCA1, what the Backend says (read end) | CAP_READ, CAP_EVENT |
| KCA1, zones of other servers (write end) | CAP_WRITE, CAP_EVENT |
| receiving end of the socket pair for the sockets to upstreams (14.11) | CAP_RECV, CAP_EVENT |
| each of these sockets, connected by the manager | CAP_RECV, CAP_SEND, CAP_EVENT |
| state directory | CAP_LOOKUP, CAP_READ, CAP_WRITE, CAP_SEEK, CAP_CREATE, CAP_FTRUNCATE, CAP_FSYNC, CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET, CAP_UNLINKAT |
| replay file | CAP_PREAD, CAP_PWRITE, CAP_FSYNC |
| state directory once more, to read `client.key` (14.11) | CAP_LOOKUP, CAP_READ, CAP_FSTAT |
| directories `servers` and `seq` below it: the client's files (7.1, 9, 10) for the servers that zones come from. They are opened, or made, before the sandbox | CAP_LOOKUP, CAP_READ, CAP_WRITE, CAP_SEEK, CAP_CREATE, CAP_FTRUNCATE, CAP_FSYNC, CAP_FSTAT, CAP_FLOCK, CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET, CAP_UNLINKAT |
| directory `spool` below it, for the batches of 13.5 and the buckets of large feeds: emptied at every start, nothing in it has to last | CAP_LOOKUP, CAP_READ, CAP_WRITE, CAP_SEEK, CAP_CREATE, CAP_UNLINKAT, CAP_FSTATFS |
| stdin and stdout (`/dev/null`) | CAP_READ, CAP_FSTAT; CAP_WRITE, CAP_FSTAT |
| stderr (log pipe) | CAP_WRITE |

A process that is trusted less writes to the one that is trusted more on a pipe, which carries nothing but octets. A unix socket is one-way, from the side that is trusted more; one that listens is not meant.

`PROC_TRAPCAP` is enabled in test builds, so a missing warm-up is a crash in CI and not a surprise in production.

### 14.4 Restart

- As for `karidns-dbloader`: the pair is restarted alone, delay 1, 2, 4 ... 60 s, reset after 10 minutes of uptime, no hard stop.
- **The manager keeps the UDP descriptors open the whole time** (the one exception is a socket that has to be replaced, 14.2). While the daemon is down, datagrams wait in or overflow the socket buffer, and no ICMP port unreachable is sent. A scan does not see the restart.
- New KCW1 and KCR1 pipes are made for each start. The Backend's **four** ends go to it in one message with `SCM_RIGHTS`, over a control pair that exists since before the forks and is one-way (manager to Backend). The manager limits them before it sends them, and the Backend checks their rights before the first use.
- **`restart-on-crash`.** When the whole server is started again after a crash, every descriptor is closed for the time of the delay (1 to 16 s). During it the port is closed and the kernel answers with ICMP. This is the same as for a server that is not running (L1).
- Datagrams that waited in the buffer are judged as usual; old ones fail S4.

### 14.5 State files

In `/var/db/karidns/ctrl`, 0700, owned by `karidns-ctrl`:

| File | Contents | Written |
|---|---|---|
| `server.key` | current seed, optional NEXT seed | temporary file, `fsync`, rename, `fsync` of the directory |
| `peers` | versioned TLV: name, rights, keys with state and locator, revoked hashes, SHA-384 over everything. A peer that is not approved yet is never in this file | the same |
| `replay` | fixed-size records in two areas | in place, below |
| `client.key`, `servers/`, `seq/` | what a client has (docs/karidns-ctrl.md), for the servers that zones come from (14.11). `karidns-ctrl serve` reads them for every handshake, so they can be made and changed while it runs; it writes a profile only when that is as it was read | as the client does |

`replay` has 512 records (256 peers with at most 2 locators each, 10.2) of 64 bytes, in area A and again in area B, each area aligned to 4,096 bytes. A record is `locator (16) || last_ts (8) || seq (8) || reserved (16) || T16(H(the first 48 bytes))`.

- **Write.** Updates of a record alternate between the areas, each with `seq` + 1. A torn write damages only the copy being written; the other one is the previous good value, which is the last one that was answered. **If a write or its `fdatasync` fails, the next write of this record goes to the same area again.** The area alternates only after a success, so the last good copy is never overwritten while the other is in doubt.
- **Read.** Both copies valid: the one with the larger `seq` counts. **One or both invalid, or no record for a locator that is in `peers`: recovery (7.3).** Taking the older copy silently would bring back an old `last_ts` and answer a replay.
- **Extent of damage.** The areas are aligned, so damage to one sector never hits both copies of a record. It can hit one copy of up to 8 records (512-byte sector) or 64 (4,096), that is, of several peers. Each of them goes through recovery.
- **Free records and order of writes.** A record whose locator is not in `peers` is free, whatever it contains. Two rules follow, for enrollment, rotation, revocation and expiry alike: *a locator enters `peers` only after both copies of its record are durable, and its record is used again only after the locator has left `peers` durably.* Every locator in `peers` thus has a record of its own, and 512 records are enough even with 256 peers that all have two keys. **Replacing a PENDING key** (10.1), in this order:
  1. write `peers` without the old PENDING key and its locator, durably; then drop its slots and sessions in memory;
  2. write both copies of the new record (into the place just freed, or any free one), one after the other, durably;
  3. write `peers` with the new PENDING key and locator, durably;
  4. answer KEY_ROTATE.

  A crash after 1 or 2 leaves the peer with its ACTIVE key and no PENDING one; the record written in 2 is free. A crash after 3 leaves the new PENDING key in place without the peer knowing its locator; the peer goes on with the ACTIVE key and calls KEY_ROTATE again. If a write fails, the answer is FAILED and the state is that of a crash at this point.
- A full disk cannot block the update, because the file has its full size from the start (on ZFS, copy-on-write still needs free space).

**An error after the rename.** `server.key` and `peers` are replaced by rename. An error up to and including the `rename()` leaves the old file as it was, and is reported as "not stored". When the `fsync` of the directory fails after it, neither answer is true: the new file is there, but a crash may bring back the old one. The daemon logs CRIT and exits (code 81). The next start reads whichever complete file is there.

`fdatasync` runs on the event loop. A slow disk delays the control channel, not DNS. Stalls of 3 s have been seen on loaded VMs; the client's retry covers that.

If `peers` is damaged the daemon does not start: CRIT, DNS keeps running. It never starts with a partial list.

### 14.6 Memory

The protocol process, every bound reached at once:

| Item | Calculation | KiB |
|---|---|---|
| Reassembly (8.2) | 64 x 9,344 bytes | 584 |
| Sessions | 64 x 56 KiB, see below | 3,584 |
| Idempotence tables (12.5) | 256 peers x 64 x 256 bytes | 4,096 |
| Receive pool (11.5) | 4,608 fixed for 64 sessions + 3,584 for bulk transfers (at most 1,280 per peer) | 8,192 |
| Send pool (11.5) | 1,024 small (at most 64 per peer) + 3,072 large (at most 1,024 per peer) | 4,096 |
| Peer keys, imported | 256 x 2 x 12 KiB | 6,144 |
| Locators: tag keys, budgets, `last_ts` | 513 x 512 bytes, rounded up | 257 |
| KCW1 buffers at this end | 257 in (the longest answer) + 257 out (32 requests of at most 8) | 514 |
| An answer that gets the counters of this process (15) | the longest answer | 257 |
| **Total** | | **27,724 = 27.1 MiB** |

- A session's 56 KiB: 1,024 records of sent packets of 32 bytes (32; a sender has at most 1,024 packets in flight), the kept NEXT_KEY message (12), 36 stream records of 128 bytes (4.5; twice the 18 of 11.2), replay window, keys, congestion state (4), reserve (3.5).
- With results of 4 KiB kept per request the idempotence tables alone could reach 256 x 64 x 4 KiB = 64 MiB; hence the 256-byte entries.
- Not in the sum: program, libraries and heap overhead of the process, the kernel's socket buffers (512 KiB per UDP socket), the helper (one datagram buffer), and the 1,088 KiB that KCW1 takes in the Backend's control thread (14.7).

In normal use most of this is never touched, and a few MB are resident. This fits a host with 512 MB.

### 14.7 Backend wire (KCW1)

Two pipes between the Backend's control thread and `karidns-ctrl`, a byte stream in each direction. Frame: `"KCW1" || type (1) || reserved (3) || length of the body (4)`, then the body:

| Type | Direction | Body |
|---|---|---|
| 1 HELLO | both, the first frame and only the first | version (2) = 1, reserved (2), ceiling (4): that of the Backend; 0 from `karidns-ctrl` |
| 2 CEILING | Backend to `karidns-ctrl` | ceiling (4), after a reload that changed it, before the answer to a remote RELOAD or RECONFIG |
| 3 REQUEST | `karidns-ctrl` to Backend | peer name (64), rights of the peer within the ceiling (4), reserved (4), envelope of 12.2 (40), TLVs; at most 8 KiB as a whole |
| 4 RESPONSE | Backend to `karidns-ctrl` | envelope (40) without MORE, TLVs; at most what 12.3 gives the operation |
| 16 to 31 | | reserved for bulk data; an error in this version, as every other type |

- **Token.** The `request_id` of the inner envelope is not the peer's: it is `slot (4) || seq (8) || 0 (4)`, the place of the call and its number. A RESPONSE is taken only by the call in this slot, if it runs, has this number, and asked the Backend for this operation. Everything else is dropped, counted and logged once a minute. The answer to a call whose peer has already got TIMEOUT still arrives here: it frees the place.
- **Whoever breaks the framing ends the connection,** since the next frame cannot be found. The Backend closes its pipes and goes on with DNS and `karictl`; `karidns-ctrl` ends, and both processes are started again with new pipes and the usual delays. An operation that runs in the Backend is not called back.
- **The ceiling counts twice.** `karidns-ctrl` allows what the configuration pipe (14.3) and the Backend both allow. The Backend compares the rights in the request with its own ceiling again.
- When the connection ends, the requests that wait for an answer get BACKEND_DOWN if they only read, and **TIMEOUT if they change something**: the outcome is unknown.

- **Asynchronous in both directions.** The control thread never waits for `karidns-ctrl`: input and output are buffered (64 KiB in, 1 MiB out) and output continues on EVFILT_WRITE. **One request at most is started in a turn of the thread, after everything that `karictl` wants, and only when there is room for the longest answer of its operation;** until then it stays in the input, and `karidns-ctrl` shares the places among the peers (12.4a). An operation that ends later, such as RELOAD_ZONE for a zone of the database, has 4 KiB of the output reserved from its start; at most 24 of them wait at a time, a further one gets BUSY. If no octet is taken for 30 s while something waits, the Backend ends the connection. `ctl_send_all()` is not used here.
- `reload` and `reconfig` run on the control thread as today. The answer is a later frame. While they run, `karidns-ctrl` keeps serving other peers and answers a repeated id with IN_PROGRESS.
- Memory for these frames is taken in the control thread, not on the query path.
- Each side treats the other's bytes as hostile: bounds checks, no trust in lengths, one fuzz harness per direction. The Backend cannot start an operation; it only answers.

A relay needs `serve` to be an initiator as well. Its sockets would be made and connected by the manager. This does not touch the wire protocol.

### 14.8 OpenSSL and packages

- Both programs are in a package of their own, `karidns-ctrl`, on 14.x and 15.x: a host with only the WebAdmin does not need the server. The server package does not contain them.
- FreeBSD 15.x: base OpenSSL 3.5.
- FreeBSD 14.x: the package is linked to an OpenSSL 3.5+ package with an rpath. The server package stays on base OpenSSL.
- The version reported by `pkg-config` is never trusted (FreeBSD-EN-26:21). At **run time** the daemon fetches ML-KEM-1024, ML-DSA-87, P-384 ECDH, AES-256-GCM, HKDF, HMAC and SHA-384 and runs a self-test:
  1. ML-KEM-1024: keygen from seed, encapsulation with fixed `ikme`, compare with the stored answer; decapsulate; decapsulate a changed ciphertext and require *success with a different secret*.
  2. ML-DSA-87: key from seed, verify a stored signature, reject a changed one and one with another context.
  3. P-384 ECDH: a public known-answer vector (RFC 5903 §8.2 or NIST CAVP, KAS ECC CDH primitive), and one **whose shared x-coordinate begins with a zero byte**, compared over all 48 bytes. Must be refused: 97-byte shares that begin with `0x02`, `0x03`, `0x06`, `0x07`; 97 zero bytes; a coordinate >= p; a point off the curve. HKDF, HMAC, GCM: one vector each.
  4. The complete key schedule against vector 1 of this document's vector file.
- If anything fails: CRIT, exit code 78, the manager retries with back-off, DNS keeps running. There is no fallback to classical algorithms. `karicheck conf` runs `karidns-ctrl --self-test` when the block is configured, and reports an error.

### 14.9 Configuration

```
options {
  remote-control {
    listen-on { 192.0.2.1; 2001:db8::1; };              // required; UDP port 954 unless "port N"
    allow-from { 198.51.100.0/24; };                    // optional
    permissions-ceiling { read; reload-zone; notify; }; // default: read
    user "karidns-ctrl";                                 // required
    tx-user "karidns-ctrl-tx";                           // required, another UID (14.2)
    state-dir "/var/db/karidns/ctrl";
    admin-socket "/var/run/karidns/ctrl-admin.sock";
    bulk-rate-limit 100M;                                // bit/s, M = 10^6
    ctrl-path "/usr/local/bin/karidns-ctrl";             // where the two programs are
    tx-path "/usr/local/libexec/karidns-ctrl-tx";
  };
};
```

- Without the block nothing is started and no socket is opened (default). With it, `karidns` has to be started as root: the two processes need two different UIDs. Test builds may run both under one user, with a WARNING.
- **The port is UDP 954 when `port` is left out**, on the server and in the address that a client is given. It is below 1024, so no local user without root can take it while `karidns` is down. IANA has not assigned it.
- Addresses are explicit; `any`, wildcard, multicast, link-local and IPv4-mapped addresses are errors, so that an answer always leaves from the address that was asked, and a socket that was tampered with can be recognised (14.2).
- `listen-on`, `user`, `tx-user` and the paths need a restart. `allow-from`, the ceiling and the rate limit follow a reload. **What becomes narrower ends open sessions**: one from an address outside the new `allow-from` ends without an octet, and one of a peer that has lost a right ends with CLOSE. The manager passes them to both processes over their configuration pipes (14.2, 14.3). The Backend has the ceiling from the configuration that it read itself, and applies it on its own (14.7).
- **After a reload** the Backend writes a number to a pipe, and nothing else. The manager then reads the configuration file itself, at most once a second, and takes only these three values. A compromised Backend can cause a needless reading of the file; it cannot widen `allow-from`.
- `bulk-rate-limit` is never cut silently: the helper's ceilings are computed from it (14.2), and `karidns-ctrl` logs all of them at start and after a reload.
- Peers are not in `karidns.conf`. A remote `reload` can therefore never change who has access, and neither can the Backend.
- `permissions-ceiling` with `reload` or `reconfig` gives a `karicheck` note.

### 14.10 The zones of the feeds (KCR1)

Two more pipes between the Backend and `karidns-ctrl`, made and handed over with those of KCW1 (14.4), so that a zone of any size holds up neither the control thread nor a request: at the Backend's end they belong to a thread of their own. Frame: `"KCR1" || type (1) || reserved (3) || length of the body (4)`, then the body. The feeds are numbered from 0; names of zones are in wire form and lower case.

| Type | Direction | Body |
|---|---|---|
| 1 HELLO | both, the first frame and only the first | version (2) = 2, reserved (2) |
| 2 FEED | Backend to `karidns-ctrl` | number (2), number of peers (2), definition (8), name (64), the names of the peers (64 each, at most 64) |
| 3 FEEDS | Backend | how many feeds there are (2, at most 16), reserved (2). The list is whole now, and a feed that is not in it is gone |
| 4 ZONE | Backend | feed (2), state (1): 0 there, 1 unavailable; reserved (1), serial (4), size (8), content id (48), name. With state 1 only the name |
| 5 GONE | Backend | feed (2), reserved (2), name |
| 6 COMPLETE | Backend | feed (2), reserved (2). **What was said of this feed until here is a whole set**: only now can it be given to peers |
| 7 BEGIN | Backend | token (8), kind (1) as in a batch (13.5), reserved (3), age (4) of the version that follows: 0 when the zone begins here, 0xffffffff: not known |
| 8 DATA | Backend | token (8), 1 to 65,536 octets of the stream |
| 9 END | Backend | token (8), status (1): 0 whole, 1 the zone is not there, 2 it could not be read or written, which says nothing about the feed; reserved (3), size (8) of the stream that was sent, content id (48) of the version that it is or makes |
| 10 WANT | `karidns-ctrl` to Backend | token (8), feed (2), reserved (6), the content id wanted (48), the one that the peer has, or 0 (48), name |
| 11 CANCEL | `karidns-ctrl` | token (8) |
| 12 AGE | Backend | feed (2), reserved (2), age (4), mark (4, see below): of the zones of the feed that OLD does not name, now. It goes on from there by the clock of `karidns-ctrl`, unless it is 0: 0 is said only of a feed whose zones begin here, and stays. A feed for which it was not said has the age 0. 0xffffffff: that is not known, and nothing of the feed is given out until it is |
| 13 OLD | Backend | feed (2), state (1): 1 this zone is older than the feed, 0 no longer; reserved (1), age (4), with state 0: 0; name |
| 14 DIFF | Backend | feed (2), reserved (2), content id of the version before (48), that of the present one (48), size (8), name: a difference between the two is there. It holds until the next ZONE or GONE for this zone, or until a DIFF with size 0 and zeros as ids: there is none any more |

- **Another definition is another feed.** The definition stands for what decides which zones a feed has: the view, its `zones`, and the database of the view. When a list has another one under the same number and name, `karidns-ctrl` throws away the manifest, the changes, the batches and every transfer of the feed before it serves anybody from the new list, and has no manifest for it until the next COMPLETE. So when a view gets another database, every peer, also one that had the feed before, is answered without a MANIFEST until the new one has been read, and keeps the zones that it has.
- **A new peer waits for the next COMPLETE** also of a feed that stays the same, and is answered without a MANIFEST until then: the manifest in force can have zones that left with the same reload. The Backend therefore says COMPLETE again when only the peers have changed. A peer that was there before goes on with the manifest that there is.
- **Ages.** AGE and OLD of a set stand behind its last ZONE and GONE and in front of its COMPLETE, and hold from the manifest that is made of it on. Outside a set they hold at once. OLD ends with GONE, with state 0 and with a ZONE of state 1, and is said for a zone of the set only.
- **A mark** stands beside an age where servers are compared by it (AGE; STATE and FRESH of KCA1). Both processes have the same clock, so it is the moment itself: its milliseconds by CLOCK_MONOTONIC modulo 2^32 - 1 (in 3 octets: 2^24 - 1), and 1 more; 0: it is not said. With the age, which is rounded up, that is one moment only, however long the frame has waited, up to 49 days (4.6 hours). So an age loses nothing inside of a server.
- **A difference** (kind 1) is an answer only to a WANT whose peer has the version that DIFF has named. The Backend can answer with the whole zone all the same.
- **One stream at a time.** Every WANT gets one END, with a BEGIN and DATA before it when the zone is there; only then comes the next WANT. A CANCEL makes that END come soon; one for a stream that has ended is no error. ZONE, GONE and COMPLETE can stand between two DATA frames.
- **The Backend decides what is in a feed**, again for every WANT. When the zone has changed since the id was named, the stream is the one of now, and END says which it is.
- **Neither end trusts the other**, as in 14.7: a frame that breaks the rules ends the connection.
- **The end of a pipe ends everything that was under way**: the Backend lets go of the zone, and says everything again to the next `karidns-ctrl`. Nothing is taken over from one connection to the next.
- **The Backend holds a version of a zone while it writes it**, so `karidns-ctrl` has 30 s for a frame, and 30 s and one more for every MiB for a zone, not counting the time in which the Backend itself rests. After that the connection ends, and both processes start again with the usual delays (14.4).
- **The rights of the four ends are exact.** The Backend refuses a message with an end that is missing, has another right or one too many, and one that it has had before; the connection that stands goes on.

### 14.11 The zones that come from other servers (KCA1)

A server that takes feeds from others (13.5) has two more pipes between its Backend and `karidns-ctrl`. **The Backend decides, `karidns-ctrl` fetches:** the Backend knows what it holds, checks each manifest itself, and names what is missing; nothing is deleted because a frame says so. Frame: `"KCA1" || type (1) || reserved (3) || length of the body (4)`, then the body.

**A server without `replicate`** keeps both pipes open and says nothing on them, so that a later reload can bring the first one. `karidns-ctrl` waits for the HELLO without a limit, and serves its peers meanwhile. If the pipes end before a HELLO it goes on without them; after one the end of a pipe is the end of the connection.

Three numbers name what a frame is about, and **none is used again on a connection**, so what is still under way for something that is gone is never taken for something else. None of them is 0.

- **sub** (4): a feed that this server takes. The Backend counts them up as long as it lives, and a sub keeps its number as long as its view and the name of the feed stay. 16 at a time.
- **need** (4): one request of the Backend for a bucket or a zone.
- **token** (8): one object that `karidns-ctrl` sends.

| Type | Direction | Body |
|---|---|---|
| 1 HELLO | both, the first frame and only the first | version (2) = 2, reserved (2) |
| 2 SUB | Backend to `karidns-ctrl` | sub (4), number of upstreams (1, 1 to 4), reserved (3), name of the feed (64); for each upstream, in the order of the configuration: name of its profile (64), family (1) 4 or 6, reserved (1), port (2), address (16) |
| 3 SUBS | Backend | how many subs there are (4, at most 16). The list is whole now, and a sub that is not in it is gone |
| 4 STATE | Backend | sub (4), age (4) of what this server has of the feed, 0xffffffff: nothing: the later one of the last confirmation and the ages of the manifests that came into force, and while no manifest is in force the newest of the stored copies too; id of the manifest that is in force, zeros: none (48); mark (3, see 14.10); 0, or 1 (1): no manifest is in force, and the first 8 octets of the id are those of the one that was before the start of the server, the others 0. After a start there is an age, from the store, and no manifest |
| 5 NEED | Backend | need (4), sub (4), object (1): 2 bucket, 3 zone; reserved (3), the id wanted (48), the one that is held, or 0 (48), name of the zone |
| 6 BEGIN | `karidns-ctrl` to Backend | token (8), sub (4), need (4), object (1): 1 root, 2 bucket, 3 zone, 4 changes, 5 times; kind (1): 1 a zone as KRD1, else 0; listed (1): 1 this zone is in the list of ages; reserved (1), id (48), age (4) of this version of a zone, or of this manifest for 1 and 4 (13.5), 0xffffffff: not known, and for 2 and 5. That of a manifest confirms nothing: the Backend keeps it in memory for its next STATE; reserved (4), name of the zone. The need is 0 for 1, 4 and 5, which nobody asks for |
| 7 DATA | `karidns-ctrl` | token (8), 1 to 65,536 octets, unpacked |
| 8 END | `karidns-ctrl` | token (8), status (1): 0 whole, 1 it broke off; reserved (3) |
| 9 DONE | Backend | token (8), result (1): 0 taken, 1 it is not what its id says, 2 refused by a rule of this server, 3 not now (no memory, a reload), 4 only for kind 1: the difference is not one from the version that is held; reserved (3) |
| 10 NOT_THERE | `karidns-ctrl` | need (4), sub (4): the upstream does not give it now |
| 11 FRESH | `karidns-ctrl` | sub (4), age (4) of the zones that the last object 5 of this sub did not name, id of a manifest (48): the upstream has just said that this is the present one; mark (4, see 14.10) |
| 12 LINK | `karidns-ctrl` | sub (4), upstream (1), state (1): 1 it is in use, 0 it does not answer, or does not give what is needed; reserved (2), at most 200 printable ASCII characters, for the log and `zonestatus`: with 1 "in use", or how far this server is behind (13.5), or which upstream in front of it is left alone, until when and why |

Names of zones are in wire form and lower case, and stand in a frame only when the object is a zone.

**Needs.** Every need ends exactly once: by NOT_THERE, by an END 1, or by a DONE. Only the Backend tries again:

- **BEGIN** is followed by exactly one END, and **END 0** by exactly one DONE, whatever its result. After END 1 there is none.
- **DONE before END:** the Backend has seen enough. `karidns-ctrl` stops with END 1, and what is still under way is skipped. An END 0 that crosses the DONE gets no second one.
- **A need is never taken back.** When the Backend has no use for it any more (a newer root, a zone that is gone), it keeps the need until it has ended, and answers a BEGIN for it with DONE 3 at once, or takes what comes if it can be used. It does not ask for the same zone or bucket again before. So the connection ends only for a BEGIN with a need that never was or that has ended, or with another object, sub or name than the need has.
- **What is wanted still** the Backend asks for with a new NEED: after 1 s, then after twice as long each time, 60 s at most. After a result 2 only when the rule or the id has changed.
- **A REPL_PLAN that is answered in part** (13.5) ends none of the needs that are left out: `karidns-ctrl` asks for these again at once. NOT_THERE is for a zone that the upstream does not give: the first zone of a plan whose answer has no batch, and every zone of a plan that fails.

**Roots.** Nobody asks for them:

- `karidns-ctrl` asks REPL_HEAD with the id of the last root that it has brought and that got a DONE 0, or with that of a STATE that came later; an upstream that was not in use before is asked without an id, so that it says at once what it has. When the id in the answer is another one, it brings that manifest, by changes or as a root.
- **The next REPL_HEAD waits until the last root is in force**, because the upstream keeps that one (13.5), and a feed that changes all the time would never be there whole otherwise. Not when a bucket of it cannot be had, or when nothing of it has come for 60 s: then it asks at once. It asks without an id when there is no way by changes from that one.
- After another DONE for a root it asks with the id of this root all the same, and brings the root again after 5 s, then after twice as long each time, 60 s at most.
- **A manifest that cannot come into force** (a bucket that cannot be had, no memory, too many zones): the Backend says STATE again with the id that is in force, when it is ready to try again, after 1 s to 60 s or when there is room. The root comes again then.
- FRESH is about the manifest of the last STATE only. One that crosses the next STATE confirms no zone.

**Changes** (object 4) take the place of a root and its buckets when little has changed. The id is that of the new manifest; the content is the id of the one that it starts from (48), then the ZONES of REPL_CHANGES as they came. The Backend makes the buckets and the root new and compares the hash of the root with the id, so the manifest is as whole as one that came in buckets. DONE 1: the hash is another one. DONE 3: the manifest in force is not the one that it starts from, or too much of it would have to be made new. After both `karidns-ctrl` brings the present root at once, and neither says anything against the upstream. The new manifest can be any one between the one in force and the present one: with a feed that changes fast there is one step after the other.

**Times** (object 5): the entries of REPL_EXPIRE, all pages, one after the other; the id is that of the manifest in force. It takes the place of the list before, and one without octets says that there is none.

- **Only FRESH confirms.** Neither a manifest that comes into force nor a zone that is installed does. `karidns-ctrl` says FRESH as soon as a STATE names the manifest that the upstream has just called the present one: it has the answer already. After a step that ends before the present one there is no FRESH.
- The order is always STATE, the times of the list that belongs to the answer, FRESH. After every STATE the list is brought again, when there is one, because the manifest is another one, or because a zone has come over from another feed. A STATE that comes while a list is on its way counts too: that list was not for the zone, and it is brought once more, also one without octets. When it cannot be had, FRESH is not said, and LINK 0 says why: it does not come to its end, or has more than 128 MiB (1,000,000 zones with names of 60 octets have 67 MiB).
- The Backend marks the zones of the list, and FRESH goes past them until the next object 5. The ages in it count from its BEGIN. With a new connection there are no marks. A zone that arrives has its age, and whether it is in the list, in its BEGIN; so no zone whose age did not come with it (13.5) comes before the list is here.
- STATE, FRESH and BEGIN are made at the moment when they are sent: both sides keep moments, never ages. A frame can wait in the pipe while the other side gets no CPU, also while `karidns-ctrl` starts. STATE and FRESH have a mark for that, as AGE of KCR1 (14.10). An age without a mark counts from the last moment when that side had read everything and the pipe was empty, which both sides look at once a second at least, and at first from the beginning of the process: it can be a second too old by that, and never too young.
- DONE 1: the entries are not in order, or a name is no name. DONE 3: no memory. After both the same list is brought again with the pauses of a root.

**Subs.**

- **A sub that is gone** is no error, because the two directions cross: the Backend skips its frames, and answers none of them. `karidns-ctrl` ends an object of such a sub with END 1.
- **A new connection** begins with HELLO; the Backend then says SUB for each sub, SUBS, STATE for each sub, and its NEEDs. The end of a pipe ends everything that was under way, as in 14.10, and the Backend keeps its zones.
- **A server that takes no zones** from others closes the two pipes without a HELLO. That is no error and is not logged: `karidns-ctrl` has nothing to do here then, and remote control and the feeds that it gives go on. An end after the HELLO of the Backend, or a frame that breaks the rules, also as the first one, ends `karidns-ctrl`, and the manager starts both processes with new pipes.

**Rules for both:**

- **One object at a time for each sub.** The next BEGIN of the sub comes after the DONE of the last one, or after its END 1. Objects of other subs, FRESH, LINK and NOT_THERE can stand between BEGIN and END. At most 500 needs of a sub have not ended.
- **No end waits for the other.** The descriptors do not block, and each end reads what there is to read whether or not it can write. The Backend puts a NEED into its queue only while less than 64 KiB wait there, and keeps room beside them for everything else: SUB, SUBS and STATE for 16 subs, and 16 DONEs. `karidns-ctrl` has one DATA of each sub waiting at most and reads no more of it from the upstream until that one has left; a FRESH or LINK takes the place of one of the same sub that still waits. There is no time limit: nobody waits for this connection, so a side that is slow holds up these zones and nothing else.
- **A zone can come in a newer version** than the one that was wanted (13.5): BEGIN has the id that it has. The Backend takes it when the content has this id and the manifest in force lists the zone.
- **A newer root**, when one comes, takes the place of the one whose buckets are being fetched.
- **The upstream in use** is left for the next one in two cases, and for one that knows more when its age does not go on (13.5, "An answer is no confirmation"), or when it has an older state than this server:
  - **Nothing is heard of it** for 60 s: no FRESH and no DONE 0, whatever the reason. The time stands still while an object is on its way, and goes on from there if it is not taken.
  - **It gives its manifest, and not what is in it:** something is needed, and for 120 s nothing of it has come, that is, no chunk of an object that can still be right, and no DONE for a need, except for DONE 1. Or the root had DONE 1 or 2, or DONE 3 for the second time. This upstream is then left alone for 10 minutes.
  - An upstream that is only slow, or has no place for this one now and then, is not left. A root or a bucket has 60 s, and 1 s more for each 64 KiB: after that it no longer counts as on its way, even if an octet of it comes from time to time. Both times stand still while it is the turn of the Backend, and while the sub waits for the two places that other subs have at the same upstream; the second one also while the upstream is not there at all.
- **When an upstream is left,** the object that is on its way ends with END 1, every other need of the sub with NOT_THERE, and the root of the new upstream follows. The next one is the first one behind it, in the order of SUB and round again, that was not left in the last 10 minutes. If there is none, an upstream of which nothing is heard is left all the same; one that gives its manifest stays in use, and is asked again and again with the usual pauses.
- **The upstreams in front** of the one in use are asked once a minute, except for the 10 minutes. One of them is used again when it has given a manifest that may be taken (13.5), not when it merely answers: one with the id of the last STATE, or a root that has the right hash. One that gave a manifest and nothing else the last time has to wait until nothing is needed, or until the one in use gives nothing either: a transfer of more than 10 minutes would never end otherwise.
- **LINK 0** has the reason each time, before the next upstream is used: what the upstream said or did, and what it did not give. When there is no other one, it holds until something of what is needed is here and has its DONE.
- **Sockets.** The manager makes and connects one UDP socket for every address of an upstream, also when several feeds name it, and hands it to `karidns-ctrl` over a one-way socket pair, with the address. SUB has the same address, and `karidns-ctrl` waits for the one of the two that comes later; an address in the profile does not count. The socket pair is there from every start on, also without a feed, and a new `karidns-ctrl` gets all sockets again. **Only a word of the manager closes a socket** (the address with nothing, or with another socket), never a SUBS, because the two ways have no order between them. While an address cannot be connected the manager tries again. A reload that adds or changes a feed needs no new `karidns-ctrl`, and a session with an address that stays goes on.
- Neither end trusts the other.

**How `karidns-ctrl` asks** (src/ctrld/ctrl_sub.c, ctrl_up.c):

- **REPL_HEAD** has WAIT 30 s. After an answer that is no news and comes before its time, or no answer, the next one goes out after 1 s, then after twice as long each time, 30 s at most. An upstream lets six wait (13.5): with *n* > 6 feeds from one they take turns, each is asked for about once in 30 s, and WAIT is chosen so that a place becomes free every 30/*n* s.
- **REPL_EXPIRE** is asked page by page as soon as an answer to REPL_HEAD has a new TIMES, and the next REPL_HEAD goes out only when the last answer has led to a FRESH, or cannot: with a feed that changes all the time nothing would ever be confirmed otherwise. A list that cannot be had counts as something that is needed and does not come.
- **REPL_CHANGES** is asked first when REPL_HEAD names another manifest and one is in force at the Backend, with the id of that one. The answer goes to the Backend as object 4, whichever manifest it leads to. While there is LEFT the next one is asked, and no REPL_HEAD but the one for the end of the steps (13.5), unless the step does not come into force at the Backend for 60 s: then REPL_HEAD goes on. It is asked from there as soon as that manifest is in force, without a REPL_HEAD between them; when that has lasted for 10 s, LINK 1 says "in use, and behind", with the number, every 10 s at most. In every other case (no answer within 15 s, another status) the present root is fetched, and REPL_CHANGES is not asked again before another manifest is in force.
- **REPL_PLAN** can take minutes, when a zone is large or others are before this one. After 120 s without an answer the same plan is asked for again, beside the first request, and so on with pauses of 1 s to 60 s. An upstream that still works at the first one says BUSY to the second; it would throw its work away if the first one were given up. One that has lost it answers the second. The first one ends after 600 s.
- **REPL_BUCKETS** is how every bucket is asked for first, up to 128 at once and two requests at a time at an upstream, over all feeds. Each bucket of the answer is hashed, and only one with the id that is wanted, which is the one that the root has, is given to the Backend. One that is not in the answer, or is not what its id says, is asked for with BULK_GET; so are all of them after an answer that is no answer. BUSY means later (1 s to 60 s). An answer counts as a chunk does for the 120 s above, as long as something of it is on its way to the Backend.
- **Two transfers at a time** at an upstream, over all feeds: manifests first, then the one that has waited longest. One that breaks off goes on behind its last chunk, also in another session; after three without a chunk the object cannot be had. BUSY, for a plan or an object, means later (1 s to 60 s) and never that something is not there.
- **What is given to the Backend:** a manifest and a bucket only when they have the id that was asked for. The id of a zone is what the upstream says, and the Backend computes it. A zone that the Backend does not want to its end is skipped, up to 16 MiB; behind that the batch is given up, and the zones that are left are asked for again.
- **While there is no session** needs stay open: they end with NOT_THERE when the next upstream is used. With only one upstream they, and what is under way, go on when it is back.
- **A session** is replaced before it is too old (6.4), and when nothing has come for 10 s although something was sent that has to be acknowledged: an upstream that was started again does not know it any more. The old one goes on until the new one has said HELLO. The next try after a failure begins after 1 s, then after twice as long each time, 60 s at most.

## 15. Logs and counters

- NOTICE: enrollment opened, waiting for approval, approved, rejected, expired; revocation; removal; rotation; state-changing requests; start with the budgets.
- WARNING, each at most once a minute per peer or in total: clock difference (possibly unverified); replay record damaged, with the end of the wait; verify budget used up; governor active (at once when it takes hold, then with the counts since the last message); session table full. (Peers that have not confirmed the NEXT key are in `karictl remote show`.)
- CRIT: two keys for one enrollment code; a key that does not match `--expect-fingerprint`; UDP socket found connected or without its bound address; self-test failure; `peers` damaged; revocation or removal not durable.
- Datagrams that fail S1 to S3 are only counted. An attacker must not be able to write the log.
- Counters, one per row of 7.2 and per budget, plus `tx_datagrams_handshake`, `tx_datagrams_session` and `hs2_bad`: in `karictl remote show` and STATUS. The adversarial tests check both silence and these counters.
- No log line contains a code, a seed, a shared secret or a full public key. Fingerprints are the first 16 bytes of H(pk) in hexadecimal.

## 16. Threat model

### 16.1 Assets, in order

1. The database and the DNSSEC private keys. **They are not reachable through this protocol:** no operation returns zone contents, key material or credentials.
2. DNS service: availability and correctness of answers.
3. The right to change server state (reload, rollback and so on).
4. Signing keys of the server and the peers.
5. Operational information: zone names, counters, versions.

### 16.2 Adversaries

| Id | Adversary |
|---|---|
| N1 | Internet scanner, blind flooder with spoofed sources |
| N2 | On-path attacker: reads, drops, changes, injects, replays |
| N3 | Recorder with a future quantum computer |
| N4 | Attacker who breaks P-384 or, alternatively, ML-KEM |
| P1 | Thief of a peer's key |
| P2 | Former operator who holds public keys, locators or old codes |
| H1 | Compromised Backend |
| H2 | Compromised `karidns-ctrl` protocol process, or compromised helper `karidns-ctrl-tx` |
| H3 | Local user without root on the DNS host |
| H4 | Root on the DNS host, or on the client: **out of scope**, holds everything there |

### 16.3 Threats and answers

| Threat | Answer | Left over |
|---|---|---|
| N1 finds the service | 0 bytes (7.2) | L1 |
| N1 exhausts CPU or memory | governor, tag before slot, fixed table (8) | **the control port can become unusable during the flood**, not only slow (8.4); DNS and local `karictl` go on |
| N1 uses the server as amplifier | ratio below 1 (8.6) | N2 variant: L2 |
| N2 reads traffic | hybrid key exchange, AEAD | sizes, times, locator: L5 |
| N2 changes or injects | signatures, AEAD, transcript | can always drop packets |
| N2 replays packet 1 | strictly increasing persisted timestamp; recovery when a copy is damaged (7.3) | L2. **Assumption:** after a damaged copy, the combined clock error `e + b < 10 s` (ahead at the lost answer plus behind at the end of the 2W + 10 s wait). R1 can fail only if storage was corrupted (or `fsync` was reported falsely) *and* `e + b >= 10 s`. An ordinary power loss is covered with any clock |
| Writing `replay` fails (disk full, I/O error) | fail closed: no answer without S14 (7.2) | the control channel is silent to new handshakes; DNS goes on |
| N2 copies fragments of a packet 1 in flight | caps per locator; answered at most once (7.2) | that attempt fails: L2, L6 |
| N2 replays data | packet number window | none |
| N2 injects a false HS2 | sealed_R; candidate table (7.1) | with both public keys: that attempt fails, client CPU at most about 40 ms (at most 16 verifications) |
| N2 floods one session with false DATA | failure budget per session (8.3) | that session only |
| N3 decrypts recordings | ML-KEM-1024 | - |
| N3 forges signatures | ML-DSA-87 | - |
| N4 breaks one key exchange | the other one holds (6.2) | authentication has no hybrid: L7 |
| P1 acts as the peer | rights and ceiling; budgets per peer (12.4a); no local-only operation; log; revoke | acts within its rights until revoked |
| P1 rotates the stolen key first | `revoke` and enroll again, never `rotate` (10.1) | the genuine peer is locked out until then |
| P1 impersonates the server to the peer | not possible: needs sk_R | - |
| P1 reads older recordings | not possible: ephemeral keys | - |
| N2 or P2 floods one or many locators | budgets per locator with a guarantee outside the shared pool (8.3) | the attacked peers: L6. **Every other peer keeps its guaranteed tags and verifications**, and its reassembly slot while at most 62 other locators are used at once. With the keys of 63 or more pairs, other peers' slots can be evicted too (8.2) |
| P2 uses an old code | in memory only, one use, 10 min | - |
| **Thief of a running enrollment code is first** | PENDING without rights until root has compared the fingerprint (9.2), or a fingerprint given in advance (9.4); a second key closes the window | root approves without comparing |
| H1 enrolls or approves a peer | no path to the admin socket (9.1) | H1 can lie in answers and ignore commands |
| H1 attacks `karidns-ctrl` | KCW1 parsed as hostile, fuzzed, own user | - |
| H2 (protocol process): this server's identity | capability mode | has the server's seed: can impersonate this server until its key is replaced |
| H2 (protocol process): **writes `peers`** | ceiling enforced by the Backend; `peers` output on the DNS host | **can approve or add a peer that survives restarts**, with rights up to the ceiling. After such a compromise: new state directory, new server key, enroll all peers again |
| H2 (protocol process): uses the helper to send UDP | the helper's own guards (14.2) | datagrams of at most 1,200 bytes that begin like KDCTL/1, to unicast addresses (inside `allow-from` if set), within the rate limit |
| H2 (helper): reads keys or state | own UID, empty `chroot`, no inherited descriptor (14.2) | - |
| H2 (helper): sends UDP | own UID; no other listening role | arbitrary UDP from this port, and other network traffic from sockets that it opens |
| H2 (helper): **`connect()` on the shared socket**, also followed by `connect()` with AF_UNSPEC | `getpeername()` and `getsockname()` every second; the manager replaces the socket (14.2) | from the `connect()` until the new socket is bound: up to 1 s until it is noticed, then the end of both processes and the replacement. In this time others get ICMP port unreachable, or nothing: DoS of the port and a violation of R1. Then the restart delay of 14.4: silent, but without service. It can happen again each time the helper is compromised again |
| H3 opens enrollment | socket 0600 root, directory, `getpeereid` | - |
| Theft of the server's state directory | - | impersonation of this server to its peers until the key is replaced; no decryption, no access to other servers; with the peers' public keys the thief is an A2 for all of them |

### 16.4 Known limits

- **L1. The port is silent, not invisible, and it is silent while `karidns` runs.** Before the start, after the end and during the delay of `restart-on-crash` (14.4) it is a closed port like any other. FreeBSD answers a datagram to a *closed* UDP port with ICMP port unreachable (rate-limited; `net.inet.udp.blackhole` is 0 by default). The open control port answers nothing. A scan of a host without a packet filter therefore sees "open or filtered" on this one port. To make it look like the others, drop unsolicited UDP in the firewall or set `net.inet.udp.blackhole=1`. The documentation gives a `pf` example with `allow-from` addresses. What a scan can never learn is what the port is.
- **L2. Delivering a genuine packet 1 first.** An attacker who sees an HS1 pass can send a copy of all six datagrams from its own or a victim's address. It does not have to hold anything back; it only has to be faster. The packet is genuine and new, so the server answers **once**, with 6,724 bytes for the 7,200 received. The attacker cannot use the session: it lacks the ephemeral keys. The genuine copy that arrives later is a replay and gets silence. The peer's next attempt works **if the attacker does not win again**; one who wins every time keeps the peer out (L6). This is the one case in which bytes go to a party that is not authenticated. It cannot be prevented without knowing the initiator's address in advance. `allow-from` limits the destinations to those addresses; it does not stop someone who spoofs the peer's address with another port.
- **L3. Clocks.** Authentication depends on time. A wrong clock locks peers out silently. The log line of 7.2 and the table in 10.4 are the answer. Local `karictl` always works.
- **L4. Rolling back the disk.** Restoring a snapshot or backup of the state directory brings back an older `last_ts` in two valid copies, which the check of 14.5 cannot notice, and possibly a revoked peer. For replays the exposure is limited to packets not older than W at that moment. For revocation it is not limited: after a restore, check `karictl remote peers`. The documentation says so.
- **L5. Metadata.** An observer sees addresses, sizes, times and the locator, and can link the handshakes of one peer. Rotation changes the locator. A signature in HS1 is sent in clear; someone who holds pk_I and pk_R can check it and so recognise the peer. **The datagram tags allow the same more cheaply:** whoever has a candidate pair (pk_I, pk_R) can compute the tag of one recorded datagram offline and so confirm which pair a locator belongs to.
- **L6. Locking out one peer.** Possible for:
  - *A1*, who has seen a locator on the wire: use up its tag budget (guarantee and cap, about 54 datagrams/s) with false tags, from anywhere; or win the race of L2 each time.
  - *A2*, who also knows both public keys: use up its verify budget (about 4 false HS1 per second). *An A2 on the path* can also spoil single attempts: HS2 at the client (7.1), and **HS1 at the server**: a forged fragment with the source address, `hs_id` and timestamp of the genuine HS1 that arrives first takes its place in the slot (the first copy stays, 8.2), the message fails at S9, and the attempt is lost with one token of the verify budget.

  **Other peers.** Their guaranteed tags and verifications cannot be taken by anyone, and DNS is not affected. Their place in the reassembly table is safe as long as at most 62 other locators are used at the same time. **An attacker who holds the public keys of 63 or more other pairs (for example from a stolen state directory or backup of the server) and uses them simultaneously can evict the slots of peers that it does not attack directly**, above all with a burst (8.2). Attempts of those peers then fail with some probability, and are repeated.

  For the attacked peer, the part reserved for the last good address (8.3) helps only while the attacker does not spoof that address and does not empty the shared pool. Measured: with false tags from another address at 20,000/s all calls of the peer succeeded; with its own address spoofed 1,000/s were enough to stop 5 of 7. A higher cap per locator would only move that number, and it would give an A2 more slots to push out (8.2). Remedies: `allow-from` and a packet filter against attackers who cannot spoof; or a rotation of the peer's key, which changes locator and tag keys. A rotation needs an open session, but not the verify budget of S8; false DATA can still disturb that session (8.3). If the public keys of many peers are known, rotating the server's key (10.2) changes every locator and every tag key; after a theft of the state directory the stricter rule at the end of 10.2 applies. Without a session, enroll the peer again. If the key itself may be known to the attacker: revoke, never rotate (10.1).
- **L7. ML-DSA-87 is alone.** If it is broken, an active attacker can impersonate either side. Recorded traffic stays safe. A second signature was not chosen. A P-384 signature (96 bytes) would fit into the padding of HS1 (492 bytes) but **not of EN1 (92 bytes)**, and EN2 would grow to 9,620 bytes, more than the 9,600 received. It is possible as suite 0x02 with one more datagram in EN1.
- **L8. Snapshots of a running VM** repeat RNG state and, worse, live sessions: AES-GCM nonce reuse. Sessions MUST be discarded after a restore (6.7). The protocol cannot enforce this by itself.
- **L9. Side channels.** Constant-time behaviour is that of OpenSSL. Local attackers on the same CPU are not considered beyond this.
- **L10. Traffic is not padded.** An observer can guess the kind of operation from sizes.
- **L11. Optimistic acknowledgements** by an authenticated peer defeat the congestion control up to `bulk-rate-limit` (11.3).
- **L12. Authenticated peers together** can still use up what is shared: 20 handshakes per second (20 peers at 1/s), the session table (16 or more peers; the last 16 places are kept for peers without a session, 7.4), and the 256 small pieces of the send pool (16 or more peers with 16 each, 11.5).

## 18. Verification

### 18.1 Adversarial tests of the daemon

These tests need the daemon and come with it: a Perl script drives a small C sender for raw datagrams. **Silence is measured outside the daemon:** a packet capture on the server's interface filtered by the control port. The expected number of datagrams sent is 0, and the capture must first see a positive control (a genuine handshake). The daemon's counters must show the expected reason for each drop.

| Id | Case | Expected |
|---|---|---|
| A1 | `nmap -sU -sV` on the port; empty, 1-byte and random datagrams of every length 0 to 1,500 | 0 bytes |
| A2 | Valid DNS, DTLS, QUIC and WireGuard first packets | 0 bytes |
| A3 | The same while the daemon is stopped and restarted by the manager | 0 bytes, **no ICMP** |
| B1 | HS1 with each header field changed in turn; every wrong length | 0 bytes; no slot allocated |
| B2 | Unknown locator; known locator with a wrong tag | 0 bytes; no slot, no verify |
| B3 | Duplicate fragments, equal and different; mixed timestamps; index >= count | 0 bytes, first copy kept, genuine message still completes |
| B4 | 5 of 6 fragments | 0 bytes; slot gone after 2 s |
| B5 | Fragments in every order; loss of 1 to 5, then resent | completes; one HS2 |
| B6 | Non-zero padding; bad params; ek_I with a coefficient out of range, and x_I of each refused kind of 3.4 (`0x02`, `0x03`, `0x06`, `0x07`, all zero, off the curve, coordinate >= p), each under a genuine signature | 0 bytes |
| B7 | At the client: 1 to 4 forged HS2 fragments per position before and between the genuine ones (test holds both public keys); 4 forged ones for one position first | up to 3: the attempt succeeds; 4 first: the attempt fails and the next one works; never a false session; memory and CPU within 7.1. **Forged HS2 that open under a key of the attacker's choice, with a false sig_R, in all 4,096 combinations: at most 16 verifications, counted** |
| C1 | Flood of single fragments with valid tags from 65,536 spoofed sources, on 1, 5, 25, 62 and 100 locators (test holds the public keys). **Burst eviction:** all buckets full, then the whole burst of 25, 60, 62, 63 and 100 locators sent between the first and the last fragment of a genuine HS1 on another locator | table at 64 slots, memory constant. Up to 62 other locators: the genuine slot is never evicted, 100 % of the attempts succeed, steady and in the burst (loss-free network). 63 and more: success rate reported against 8.2 |
| C2 | Flood of complete HS1 with false signatures, on 1 and on all locators | verify rate at most 100/s + 0.2/s per locator (after the bursts), 0 bytes |
| C3 | C2, and a flood of false tags, against one locator while another peer connects | the other peer connects at once; the attacked peer connects from its last good address if that is not spoofed |
| C4 | Junk at line rate, and at 20,000, 25,000, 40,000 and 200,000/s | governor active; process CPU within 8.5; success rate reported against 8.4 |
| **C5** | **Fake tags on 5 locators**, 1,000/s each, spoofed sources; then the same on 100 locators | a peer on another locator connects at its first attempt (loss-free network); its guarantee counter shows use when the pool is empty |
| **C6** | **Fake signatures on 25 locators**, 600 datagrams/s in all, and at ten times that rate | the same |
| C7 | False DATA with the `receiver_index` and source of one session | that session slows down; a second session of another peer is not affected |
| D1 | Replay of an answered HS1: at once, after 1 s, after 110 s | 0 bytes |
| D2 | The same after `kill -9` of the daemon, after a clean restart, and after a restart of all of KariDNS | 0 bytes |
| D3 | Kill between S14 and S15 (test hook), then replay | 0 bytes |
| D4 | `replay` file deleted, truncated; **the newer copy damaged, the older copy damaged**, both damaged; each time replay an HS1 that was answered less than 1 s before the stop | 0 bytes for every replay; the affected peer connects again after 2W + 10 s; other peers connect at once. One whole sector of one area damaged: the same for every peer with a record in it, and only for these |
| D5 | Replay of DATA; packet numbers below and inside the window | no effect, 0 bytes |
| D6 | Genuine HS1 captured before delivery and sent from another address (L2) | exactly one HS2, ratio below 1; the genuine peer succeeds on its next attempt |
| D7 | (a) D4 with a clock that is behind at the start and is set right **during** the wait; (b) D4 with a clock that is still behind by 5 s when the wait ends; (c) **a write torn in S14 (test hook) and a clock that stays 1 h behind for good**; (d) restart during the wait; (e) S14 made to fail once and then a crash (test hook); (f) S14 fails permanently; (g) clock 1 h ahead at the start of the recovery, corrected later | (a) 0 bytes; the wait starts again. (b) 0 bytes. (c) 0 bytes for every HS1 that was ever answered: the intact copy holds its timestamp. (d) the wait begins again. (e) the failed write is repeated in the same area. (f) 0 bytes, ERROR in the log, DNS answers as before. (g) lockout until the time that `karictl remote peers` shows; removed and enrolled again, the peer connects at once. **Not a pass criterion:** the newer copy corrupted *and* `e + b >= 10 s` (either the clock set right only after the wait, or both server and peer were far ahead at the lost answer and corrected before restart). This is outside the assumption of 7.3; the test records the behaviour |
| D8 | **Copies in a race:** every fragment of a genuine HS1 sent again from 1 and from 16 other addresses, before and after the original | at most one HS2 for this HS1 in all; slots within the cap per locator; no effect on other peers |
| E1 | Wrong key; key of another peer with this locator; signature with another context | 0 bytes |
| E2 | Revoked key: new handshake, open session with a bulk transfer running, after restart | 0 bytes in all three; in the open session from the return of `revoke` on (FLUSH) |
| E3 | Old key after a finished rotation; both keys during the overlap; **an old session after the new key became ACTIVE** | 0 bytes; both work; the old session gets 0 bytes |
| E4 | EN1 without a window, after expiry, after success, after restart, wrong code, second key with the right code **before and during the wait for approval** | 0 bytes; window closed with CRIT in the last case, nothing enrolled |
| E5 | Backend user, and a process with the Backend's descriptors, tries the admin socket | refused |
| E6 | KEY_ROTATE while the server has NEXT; `rotate --server-key` while a peer key is PENDING, with and without `--drop-pending`; **`--finish`, with and without `--force`, while an enrollment window is open; 256 peers with two keys each, one replaces its PENDING key, `kill -9` after each step of 14.5** | BUSY; BUSY with the list, then success with the old peer key still working; never more than 2 locators per peer; BUSY and nothing changed, success after `cancel`; the replacement succeeds with 512 records, and after every kill the ACTIVE key works and a repeated KEY_ROTATE succeeds |
| E7 | KEY_ROTATE in an open session while C2 floods that locator | succeeds |
| **E8** | Approval: every operation except ENROLL_CONFIRM while PENDING; answer `n`, empty line, end of input, closed terminal, timeout; `y`; no terminal; restart while waiting; `approve` with a wrong fingerprint | DENIED for the operations; only `y` or `approve` with the right fingerprint creates the peer; nothing in `peers` before that |
| **E9** | `--expect-fingerprint` and `--pubkey`: matching key; other key; one digit changed. The options `--no-approve` and `--auto-approve` | approved without a question; 0 bytes, window closed, CRIT, error exit; unknown option |
| E10 | pk_I equal to the server's current or NEXT key, to another peer's key, to a revoked key; `name_I` with control characters | 0 bytes, not enrolled |
| F1 | Bytes sent / bytes received for every case above and for a genuine handshake, IPv4 and IPv6 | <= 1 before confirmation: **6,724 / 7,200 and 9,524 / 9,600** exactly |
| G1 | Clock of the peer +/- 119 s, +/- 121 s; server clock back 1 h | as 10.4 |
| G2 | Client `last_sent` 90 s and 1 h ahead, before and after the client's `reset-clock`; a handshake while both clocks are 1 h ahead, then both set right; `remove` and a new enrollment with the same key; then what was made for the old locator, also when its time has come | as 7.1 and 10.4; 0 bytes for the old locator |
| H1 | **DNS under attack:** a NIC-to-NIC query load, uniform and skewed, with A0, A1 and A2 floods on the control port; `main` against branch, interleaved | no measurable change against the same packets sent to a closed port |
| H2 | The same with a bulk transfer at `bulk-rate-limit` | reported; no loss of answers |
| I1 | Bulk: loss 0 to 10 %, reordering, duplication, delay (`dummynet`), rekey and `kill -9` in the middle | object hash correct; resume at a chunk |
| I2 | Bulk beside a TCP flow over the same bottleneck | shares within an order of magnitude (RFC 8085 §3.1.2) |
| I3 | 64 sessions that use all their credit; peers that never open their window; RPC while bulk fills its credit; 1 MiB chunks through a 128 KiB window; a 65th session; **a small request followed by one of 64 KiB, and a small response followed by one of 1 MiB, on one session, also with the MAX_DATA frame lost; 4 peers that never acknowledge while a fifth sends requests; 17 and 33 RPC streams at once** | memory within 14.6; RPC answered; no deadlock; no session of another peer removed; the large message starts within one round trip after the small one was consumed, or after one PING when the frame was lost; the fifth peer is served; the 17th stream gets BUSY, the 33rd closes the session |
| I4 | NACK for one chunk 4 times, for 256 chunks of 1 MiB, for chunks not sent | the sender ends the transfer at the limits of 13.3 |
| I5 | PUT and GET interrupted and resumed; PUT resumed with another object; PARTIAL, ABORTED and FIN alone | resume at the first missing chunk; start at 0; never handed over as complete |
| J1 | Every local-only command sent as every possible op number | UNKNOWN_OP |
| J2 | Same request_id twice, in two sessions, with another body; across a restart with IF_INSTANCE; **100 acknowledged state-changing requests in a row; 64 unacknowledged ones (over several sessions), then a 65th; a repeat of the first unacknowledged one** | runs once; as 12.5; all 100 run; the 65th gets BUSY; the repeat returns the stored result, byte for byte the first one |
| J3 | A Backend that stops reading, sends garbage, or dies | BACKEND_DOWN or TIMEOUT; DNS control thread never blocked |
| J4 | One peer floods STATUS and HELLO, also while NEXT exists; a second peer sends one request a second | limits of 12.4a; the second peer is served; one pair of NEXT_KEY signatures per session |
| **K1** | **As the helper's UID, outside and inside the `chroot`: open `server.key`, `peers`, `replay`, the admin socket**; the same UID configured for both processes | refused, every one; refused at start and by `karicheck` |
| K2 | Test hook: the helper connects the shared UDP socket; **the helper calls `connect()` and at once `connect()` with AF_UNSPEC, between two checks** | both noticed within 1 s (the second by `getsockname()`), CRIT, socket **replaced**, pair restarted with the new one; afterwards genuine handshakes from other sources succeed and no ICMP is sent. The time from `connect()` to the new socket, and the ICMP datagrams in it, are reported |
| K3 | Test hook: the protocol process asks the helper for forbidden lengths, types, rates and destinations (multicast, broadcast, outside `allow-from`, port 0); `bulk-rate-limit` 1 Gbit/s with a paced transfer | nothing leaves; counted; no drop by the helper's rate guard in the paced transfer |

C1, C2 and C4 to C6 also run on the smallest supported host shape (1 vCPU, 512 MB).

In group H counters must prove that the attacked path was active.

### 18.2 Unit tests and fuzzing

- The state machine in `src/ctl/` does no I/O: datagrams, time and randomness come in as arguments. Unit tests use a virtual clock and a simulated network.
- Fuzz harnesses, each with a corpus from the vectors: handshake datagram and reassembly; HS1/EN1 after the tag (signature check stubbed); HS2/EN2 with the candidate table; frames; ACK ranges; RPC envelope and TLV; bulk messages; KCW1 in both directions; the helper's records; `peers` and `replay` files; the enrollment code; the JSON input of `call`.
- Unit tests for the parts that are pure logic: every combination of valid, older, newer and damaged copies of a `replay` record with the clock cases of 7.3; the two-level budgets; the credit and pool arithmetic (**among them: a small request followed by one of the largest size, a small response followed by one of 1 MiB, the same with MORE on one stream, and a PING after a lost limit, which has to bring the recomputed value**); the choice of the slot to evict; the idempotence table when full; until when a peer is out (10.4).
- Clean under ASan and UBSan. 100 % function coverage as for all gated files. TSan is not needed for the daemon (one thread per process) but is for the changes to the control thread.
- A lint test over `src/ctl/` and `karidns-ctrl`: no `ikme`, `deterministic`, `test-entropy`, `mu` or `message-encoding` (as string or as `OSSL_*_PARAM_*` macro) outside the self-test file; **no `EVP_PKEY_derive_set_peer_ex`** at all; no option name `no-approve` or `auto-approve`.
- ktrace after `cap_enter()`: no denied call and no path lookup in a full test run, as in the pre-check.

### 18.3 Test vectors

`tests/vectors/kdctl1.txt`: all seeds, both ephemeral keys, the encapsulation randomness, th1 to th4, PRK, every derived key, all datagrams, for HS, EN and a rotation. Signatures in the vectors are deterministic (FIPS 204 §3.4), so that they can be reproduced; the implementation under test verifies them.

`tests/vectors/kdctl1_objects.txt`: a batch of two zones, one of which broke off, and a bucket (13.5), each with its content, id and object.

The C code produces the values, and a **second implementation in Perl** (hash, HMAC, HKDF and transcript written from this text; `openssl` command line for ML-KEM, ML-DSA and GCM where it can do so) must arrive at the same ones. Public ACVP vectors cover the primitives.

## 21. Sources

Specifications and code, the named sections: FIPS 203 §6.3, §7.2, §7.3; FIPS 204 §3.4, §5.2 to §5.4; SP 800-227 §4.4, §4.6; SP 800-38D §8.2, §8.3; SP 800-56C Rev. 2 (hybrid shared secrets); RFC 5869 §3.1, §3.3; RFC 6479 §2; RFC 8085 §3.1.1, §3.1.2, §3.1.6, §3.2; RFC 8446 §5.5; RFC 9001 §6.6, Appendix B.1; RFC 9002 §6, §7, Appendices A.2 and B.1 (constants); OpenSSL 3.5 `EVP_KEM-ML-KEM(7)`; FreeBSD `sys/kern/uipc_syscalls.c` and `sys/netinet/udp_usrreq.c` (releng/14.4 and 15.1; the latter 15.1 only). OpenSSL branch `openssl-3.5`: `ecp_oct.c`, `exchange.c`, `ecdh_exch.c`.

Also cited: SP 800-56A Rev. 3 §5.7.1.2 and Appendix C.2, SP 800-186, SEC 1 §2.3.3, RFC 5903 §8.2, RFC 2104, RFC 4303 §3.4.3, RFC 4648, RFC 8446 §5.3, §7.1 and §7.4.2, RFC 8899, RFC 9001 §5.4, FIPS 180-4, the SIGMA and WireGuard papers.

KariDNS sources: `dns_control.c`, `karictl.c`, `dns_config_parser.{c,h}`, `dns_wire.h`, `dns_db_supervisor.c`, `dns_snapshot_rcu.c`.

Sizes, ratios and probabilities in sections 5, 7.1, 8.2 and 8.4, and the sums in 8.3 and 8.5, were computed from the field sizes and the single timings above. They are not measurements.

## Appendix A. Constants

| Name | Value |
|---|---|
| MAX_DATAGRAM sent / accepted (DATA) | 1,200 / 1,452 |
| FRAG_PAYLOAD | 1,136 |
| CLOCK_WINDOW W | 120 s, also the limit for `last_sent` ahead of `now` |
| RECOVERY_WAIT | 2W + 10 s = 250 s, monotonic; clock step that starts it again: 5 s |
| SLOTS, SLOT_TTL | 64, 2 s |
| SLOTS_PER_LOCATOR, PER_SOURCE (/32, /64) within a locator, ENROLL | 8, 4, 2 |
| Eviction when the table is full | random slot of the locator with the most slots |
| HS2_CANDIDATES per position, combinations, verifications per attempt | 4, 4,096, 16 |
| MAC_GUARANTEE per locator | 4 per s, burst 12 |
| MAC_RATE shared / cap per locator | 5,000 / 50 per s, burst 500 / 24 |
| VERIFY_GUARANTEE per locator | 0.2 per s, burst 2 |
| VERIFY_RATE shared / source / cap per locator | 100 / 8 / 4 per s, burst 50 / 16 / 8 |
| HANDSHAKE_RATE all / per peer | 20 / 1 per s, burst 20 / 4 |
| DATA_FAIL_RATE per session | 100 per s, burst 200 |
| ROTATE_VERIFY per peer; NEXT_KEY signatures | 1 request per min, burst 3; 2 pairs per s, burst 4 |
| REJECT_RATE (governor), pause | 20,000 per s, 20 ms |
| SESSIONS total / kept for peers without one / confirmed per peer / unconfirmed per peer | 64 / 16 / 4 / 2 |
| UNCONFIRMED_TTL, IDLE, MAX_AGE | 10 s, 120 s, 3,600 s |
| REKEY_PACKETS, MAX_PACKETS | 7,000,000, 8,388,608 |
| REPLAY_WINDOW | 4,096 packets |
| HS resend, new attempts after | 1 s; 3, 6, 12 s |
| PEERS, KEYS_PER_PEER, LOCATORS_PER_PEER, REPLAY_RECORDS | 256, 2, 2, 512 (twice) |
| Hashes of revoked keys | 16,384; then the oldest goes |
| ENROLL_WINDOW, PENDING_KEY_TTL | 600 s, 7 days |
| RPC_CREDIT per session; BULK_CREDIT at the start; bulk window | 64 KiB; 8 KiB; 128 KiB to 1 MiB |
| RECV_POOL, bulk part, bulk per peer | 8 MiB, 3,584 KiB, 1,280 KiB (transfers together at most 1,224 KiB, the rest is kept for new sessions) |
| SEND_POOL, small part, large part per peer | 4 MiB, 1 MiB, 1 MiB |
| Small answers per peer | 16 pieces of 4 KiB |
| STREAMS per session at the responder: RPC, bulk; at the initiator | 16, 2; 0, 0. Session closed above twice the number |
| STREAM_STALL | 30 s without progress |
| IDEMPOTENCE entries per peer, size, result, life | 64, 256 bytes, 176 bytes, 600 s |
| Packets in flight per session | at most 1,024 |
| RPC per peer: rate, in progress | 50 per s (burst 100), 8 |
| CHUNK default (range) | 64 KiB (16 KiB to 1 MiB) |
| NACK: repeats per chunk, bytes waiting, chunks per transfer | 3, 4 MiB, 1,024 |
| Helper: handshake answers; all datagrams | 160 per s (burst 160); the larger of 20,000 per s and 1.5 x `bulk-rate-limit` / 9,600 bit |

## Appendix B. What src/ctl/ does where the text leaves room

Both sides of a connection have to agree on the first group; the second is local to one side.

**On the wire**

1. ACK (11.1): `first_len`, every gap and every range length are at least 1, and `first_len` counts the packet `largest` itself. A `largest` of 2^64 - 1 is refused.
2. Bits and flag bytes without a meaning in 11.1, 12.2 and 13.2 are treated like reserved bytes (3.2): sent as zero, refused otherwise.
3. The associated data of `sealed_E1` is `HDR(EN1)`, that of `sealed_E2` is `HDR(EN2)`, as for `sealed_R` with `HDR(HS2)`.
4. A TLV whose value cannot have the length it has (a number with 3 bytes, a name that is empty or too long) makes the request a BAD_REQUEST, whether or not the operation needs the TLV. The same holds for a NAMED_BOOL whose value is not 0 or 1.

**Local**

5. Budgets per locator (8.3): of the shared part of a locator's cap, the source of the last good handshake has its own share, so that spoofed sources cannot use up the cap before it. The last good source is set when a session is confirmed, not when its HS1 verifies: a copied HS1 does not move it.
6. Clock steps during a recovery (7.3) are measured against the difference of wall clock and monotonic clock at the last step (at first: at the start), so that small corrections in one direction add up and count as a step once they exceed 5 s together.
7. Idempotence (12.5): the hash of a request covers the operation and all TLVs except IF_INSTANCE. A client adds this TLV when it repeats a request (12.5), so the repeat has it and the first request may not; in the same instance both have to match the same entry. After a restart of the server the table is empty and nothing can match: there IF_INSTANCE itself stops the repeat with INSTANCE_CHANGED. ENROLL_CONFIRM is not entered in the table; repeating it gives the state of the window.
8. `rotate --server-key --finish --force` (10.2) removes the peers that have not confirmed the new key. They are not put on the revoked list and can enroll again. `peers` is written before `server.key`.
9. `approve` (9.2) is refused until ENROLL_CONFIRM has arrived on the enrollment session.
10. A stream that the other side has reset stays in the table until its owner has read the code, so that a request ends with the status of the server and not with a general failure.
11. A bulk receiver that resumes (13.4) hashes the chunks it already holds a few at a time, so that a large object does not stop the event loop. Until it is done, the time of the next call is `now`.
12. The enrollment window has one `last_ts` for all keys. An EN1 within W whose timestamp is not above it goes through the tag and verification budgets of the window and through S9 like a new one. If it proves a second valid key, the window closes with CRIT (9.3), so a thief who enrolled first with a timestamp ahead of the clock does not hide the genuine client. If it has the bound key, or is not valid, it is dropped silently and `last_ts` stays. For the same reason an answered EN1 does not free the other EN1 slots. This detection can fail when datagrams are lost or the budgets of the window are used up, so comparing the fingerprint over another path, or `--expect-fingerprint`, remains required.

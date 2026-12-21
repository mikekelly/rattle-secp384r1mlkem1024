# Using rattle-secp384r1mlkem1024

The API of the `secp384r1mlkem1024` crate, what each outcome means for a TLS 1.3 handshake, and
what a caller must do around it. What is proved of these functions is in
[CLAIMS.md](CLAIMS.md); how each requirement of the RFCs is met is in [DESIGN.md](DESIGN.md).

## The API

```rust
pub fn client_share(mlkem_seed: &[u8; 64], ecdh_secret: &[u8; 48],
                    share: &mut [u8; 1665], private: &mut [u8; 3216]) -> Outcome
pub fn server_respond(client_share: &[u8; 1665], m: &[u8; 32], ecdh_secret: &[u8; 48],
                      server_share: &mut [u8; 1665], shared: &mut [u8; 80]) -> Outcome
pub fn client_finish(private: &[u8; 3216], server_share: &[u8; 1665],
                     shared: &mut [u8; 80]) -> Outcome
pub fn alert(outcome: Outcome) -> Option<u8>
pub enum Outcome { Success, InvalidEcdhSecret, InvalidEcdhShare,
                   InvalidEncapsulationKey, InvalidDecapsulationKey }
```

- `client_share`: the client's key_exchange value, `share` = Q ‖ ek, and what it keeps for the
  server's answer, `private` = d ‖ dk. d is `ecdh_secret` (48 octets, big-endian), Q = dG
  (04 ‖ x ‖ y, 97 octets) from rattle-p384's `public_key`, and (ek, dk) is ML-KEM-1024's key
  pair from `mlkem_seed` = d ‖ z (FIPS 203's ML-KEM.KeyGen_internal).
- `server_respond`: the server's P-384 secret y gives its point Q' = yG and meets the client's
  point; ML-KEM-1024 encapsulates to the client's ek with randomness `m` (FIPS 203's
  ML-KEM.Encaps_internal, after §7.2's check of the key). On `Success`, `server_share` =
  Q' ‖ ct and `shared` = Z ‖ K, Z being the x-coordinate of the ECDH result in 48 octets.
- `client_finish`: d meets the server's point, and ML-KEM-1024 checks dk (FIPS 203 §7.3's hash
  check, and rattle-mlkem's stricter import) and decapsulates ct with it (FIPS 203's
  ML-KEM.Decaps_internal). On `Success`, `shared` = Z ‖ K.

ECDHE comes first in every concatenation, as RFC 10024 §4 has it for this group (X25519MLKEM768
puts ML-KEM first). The 80-byte `shared` goes into the TLS 1.3 key schedule in place of the
(EC)DHE shared secret (RFC 9954 §3.3).

## Outcomes and TLS alerts

Every outcome but `Success` leaves the outputs all zero (`share` and `private`, or
`server_share` and `shared`, or `shared`). From `server_respond` and `client_finish` it aborts
the handshake, with the alert that `alert` gives.

| Outcome | Returned by | When | Alert (RFC 9846 §6) | RFC 10024 |
|---|---|---|---|---|
| `Success` | all three | every component succeeded | none | §4 |
| `InvalidEcdhSecret` | all three | the party's own P-384 secret is refused: not in [1, n − 1] (or its public key is the point at infinity, which no such secret gives, though that is not proved). From `client_share`, draw a new secret; from the other two, the party's state is damaged | `internal_error` (80) | |
| `InvalidEcdhShare` | `server_respond`, `client_finish` | the peer's P-384 point fails validation (not 04 ‖ x ‖ y, a coordinate not below p, or not on the curve), or the ECDH result is the point at infinity | `illegal_parameter` (47) | §4.2, §4.3 |
| `InvalidEncapsulationKey` | `server_respond` | the client's ML-KEM-1024 encapsulation key fails FIPS 203 §7.2's check | `illegal_parameter` (47) | §4.2 |
| `InvalidDecapsulationKey` | `client_finish` | ML-KEM-1024 rejects the client's own decapsulation key: it fails FIPS 203 §7.3's hash check or, under rattle-mlkem's import policy, which is stricter than FIPS 203, holds a coefficient of s or t not below q. A key that `client_share` made always passes, so the client's state is damaged | `internal_error` (80) | §4.2 |

In choosing the outcome, the party's own P-384 secret is judged first, then the peer's point,
then ML-KEM-1024's verdict (the ML-KEM call runs first). RFC 10024 does not say which failure to
report when several occur, so this is a local policy; ML-KEM-1024's verdict decides the outcome
only when P-384 has succeeded.

**Why the P-384 secret is an outcome.** The secrets are the caller's randomness. RFC 9846
§7.4.2 points to SP 800-56A, whose key pairs have a secret in [1, n − 1], and rattle-p384
refuses any other. A caller that draws d uniformly from that range never sees
`InvalidEcdhSecret` from `client_share`; one that draws 48 random octets does with
probability about 2^−194. Rather than panic, or reduce d modulo n, which would bias it,
`client_share` reports it, with all-zero outputs, so that the caller draws again. In `server_respond` and `client_finish` the secret is the party's own
state, so a refused one is an internal error, not the peer's fault: `client_finish` checks its
own secret, by computing its public key, only when ECDH fails, to tell the two apart.

**Lengths are the caller's check.** The types fix every length, so a TLS caller must check
that the key_exchange value it parsed has the group's length (1665 bytes, from either side,
which fixes the point's 97 and the ciphertext's 1568) and abort with `illegal_parameter` if
not, before calling (RFC 10024 §4.2). A message that cannot be parsed at all is a different
error, `decode_error` (RFC 9846 §6). `CLIENT_SHARE_SIZE`, `SERVER_SHARE_SIZE`,
`SHARED_SECRET_SIZE`, `CLIENT_PRIVATE_SIZE` and `NAMED_GROUP` are exported for that.

ML-KEM's implicit rejection produces a shared secret without reporting a ciphertext error.
If the peers derive different secrets, their handshake traffic keys differ, and the handshake
will ordinarily fail when the client cannot authenticate the first encrypted server record,
EncryptedExtensions, and sends `bad_record_mac` (RFC 9846 §4.4.1, §5.2). Nothing here branches
on whether a ciphertext was genuine.

## Deployment notes

- **A component, not a module.** The three exchange functions are deterministic:
  `client_share` and `server_respond` call FIPS 203's internal interfaces,
  ML-KEM.KeyGen_internal, and ML-KEM.Encaps_internal after §7.2's input check. FIPS 203 §3.3
  puts the generation of randomness inside the cryptographic module, says that the internal
  interfaces "should not be made available to applications other than for testing purposes",
  and requires intermediate values to be destroyed as soon as they are no longer needed. So
  this library, like rattle-mlkem and rattle-p384, is a component for building a module, which
  must draw the randomness and wipe intermediates; it is not a module itself, and nothing here
  establishes FIPS module compliance or validation. (RFC 10024 §5 notes that in this group the
  ECDHE implementation is the one that FIPS requires to be certified.)
- **Fresh, independent randomness for every handshake.** `mlkem_seed`, `m` and both P-384
  secrets come from the caller. FIPS 203 §3.3 requires a fresh string of random bytes for each
  key generation and encapsulation, from an approved RBG (SP 800-90A, B and C) with a security
  strength of at least 256 bits for ML-KEM-1024. Draw each P-384 secret uniformly from
  [1, n − 1] with an approved generator, as rattle-p384's README says (RFC 9846 Appendix C.1;
  SP 800-56A). Never reuse any of them: RFC 9954 §2 says "Implementations MUST NOT reuse
  randomness in the generation of KEM ciphertexts", and RFC 10024 §6 points out that the
  client recovers `m` exactly, so `m` discloses whatever it reveals about the generator. And
  generate the ML-KEM and P-384 inputs independently of each other: RFC 9954 §3.2 says
  "key_exchange values for different algorithms MUST be generated independently". RFC 9846
  §4.3.8 forbids reusing a key share for several connections.
- **`private` is secret, short-lived, handshake-local state.** It is not a wire format. Wipe
  it once its share has been consumed (by `client_finish`) or abandoned, including when a
  HelloRetryRequest requires replacing the share, as one with a `key_share` extension does.
  Retain it for a share that must be repeated in a retried ClientHello, as after a
  HelloRetryRequest without one (RFC 9846 §4.2.2, §4.3.8). Wipe the seeds, `m` and the P-384
  secrets as soon as they have been used, and the shared secret once the key schedule has
  taken it. The library does not wipe the caller's buffers, and leaves copies of secrets in
  its own stack frames (the decapsulation key in `client_share` and `client_finish`, the
  client's P-384 secret in `client_finish`, and both halves of the shared secret before they
  are joined), as its components leave their temporaries. Rattle makes no claim that a wipe
  survives optimization.
- **Act on the outcome.** On anything but `Success`, abort with the alert (or, from
  `client_share`, draw new randomness), and never pass the outputs (then all zero) on.
- **Constant time is not claimed**: Rattle makes no claim about timing, and nothing here checks
  the machine code. In this crate's source, the operations are byte copies and branches on
  the components' verdicts: on rattle-p384's `public_key` and `ecdh` results, and on
  ML-KEM-1024's acceptance of a key, each of which leads to an abort (and `client_finish`
  computes its own public key only after ECDH has failed); none is on whether a ciphertext was
  genuine. In the components, by their READMEs: rattle-p384 keeps its sources' branch-free
  shape on secret data (fiat's arithmetic, selection by mask, a scan of the whole table for
  each digit, a fixed inversion chain), branches on secret data only on the bits that it
  returns (whether d is valid, whether the result is the point at infinity), and has read the
  machine code of its field operations, point formulas and scalar multiplication;
  rattle-mlkem compares the ciphertexts in decapsulation by accumulating XOR differences with
  no early exit, and selects the implicit-rejection secret by mask and blend, and has read
  those parts of its machine code. Known, and inherited from SymCrypt: rattle-mlkem's import
  of a malformed decapsulation key returns early at the first coefficient of s that is not
  below q.
- **`hybridcli` is a test program.** It prints private states and shared secrets by design.

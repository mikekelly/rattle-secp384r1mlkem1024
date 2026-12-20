# rattle-secp384r1mlkem1024

SecP384r1MLKEM1024, the hybrid key exchange of [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)
§4 for TLS 1.3 (NamedGroup 0x11ED), in [Rattle](https://github.com/anthropics/rattle), built on
two other Rattle libraries: rattle-p384's P-384 ECDH and
[rattle-mlkem](https://github.com/mikekelly/rattle-mlkem)'s ML-KEM-1024. Its contracts, proved
in AnTT, Rattle's proof assistant, state where each part of the shares and of the shared
secret lies and how long it is, the P-384 parts as functions of the inputs (by rattle-p384's
specification of its code, and by its P-384 twin given a hypothesis that rattle-p384 states and
does not prove), and each outcome. ML-KEM-1024 has no functional contract yet, so of its parts
the public contracts say only that some value of the right length is there; that it is what
ML-KEM-1024 wrote rests on the internal contracts and on reading a few lines of code. RFC 10024 registers this group as "Recommended: N" (§7.3); its sibling
X25519MLKEM768 is the recommended one.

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
- `client_finish`: d meets the server's point, and ML-KEM-1024 decapsulates ct with dk
  (FIPS 203's ML-KEM.Decaps). On `Success`, `shared` = Z ‖ K.

ECDHE comes first in every concatenation, as RFC 10024 §4 has it for this group (X25519MLKEM768
puts ML-KEM first). The 80-byte `shared` goes into the TLS 1.3 key schedule in place of the
(EC)DHE shared secret (RFC 9954 §3.3).

### Outcomes and TLS alerts

Every outcome but `Success` leaves the outputs all zero (`share` and `private`, or
`server_share` and `shared`, or `shared`). From `server_respond` and `client_finish` it aborts
the handshake, with the alert that `alert` gives.

| Outcome | Returned by | When | Alert (RFC 9846 §6) | RFC 10024 |
|---|---|---|---|---|
| `Success` | all three | every component succeeded | none | §4 |
| `InvalidEcdhSecret` | all three | the party's own P-384 secret is refused: not in [1, n − 1] (or its public key is the point at infinity, which no such secret gives, though that is not proved). From `client_share`, draw a new secret; from the other two, the party's state is damaged | `internal_error` (80) | |
| `InvalidEcdhShare` | `server_respond`, `client_finish` | the peer's P-384 point fails validation (not 04 ‖ x ‖ y, a coordinate not below p, or not on the curve), or the ECDH result is the point at infinity | `illegal_parameter` (47) | §4.2, §4.3 |
| `InvalidEncapsulationKey` | `server_respond` | the client's ML-KEM-1024 encapsulation key fails FIPS 203 §7.2's check | `illegal_parameter` (47) | §4.2 |
| `InvalidDecapsulationKey` | `client_finish` | ML-KEM-1024 rejects the client's own decapsulation key: it fails FIPS 203 §7.3's hash check or, under rattle-mlkem's import policy, which is stricter than FIPS 203, holds a coefficient of s or t not below q. The client's state is damaged | `internal_error` (80) | §4.2 |

In choosing the outcome, the party's own P-384 secret is judged first, then the peer's point,
then ML-KEM-1024's verdict (the ML-KEM call runs first). RFC 10024 does not say which failure to
report when several occur, so this is a local policy; it makes the P-384 outcomes, whose
contracts are functional, independent of ML-KEM-1024's.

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

### Deployment notes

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

## What is proved, and what is only tested

The library passes Rattle's proof check and declares no axioms, and so do its components. In
Rattle, contracts are proved of a library's MIR, and some checks run only on a whole program,
so a library's contracts count once a proved program uses them (the threat model's
["Unlinked libraries"](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md#known-holes)).
The test driver, `cli/hybridcli`, is such a program. It calls every public function of
`secp384r1mlkem1024`, and its verdict links it with `secp384r1mlkem1024`, rattle-p384,
rattle-mlkem and rattle-sha3 into a whole program whose MIR is proved, with the libraries'
contracts holding at every call it makes, and has no undefined behavior for any input; its
executable refines that MIR, by Rattle's
[backend theorem](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/README.md),
under Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md):
every fair run of the executable corresponds to a fair run of the MIR, unless the process is
killed, and the program may still abort for lack of a resource such as stack. That executable
is the one that the tests run.

ML-KEM-1024 has no functional contract yet, so each of the three exchange functions makes its
one call into ML-KEM-1024 and passes the outputs to a function of
`secp384r1mlkem1024/src/combine.rt` that does the rest; those functions take ML-KEM-1024's
outputs as parameters, and their contracts fix every byte and the outcome in terms of them.
The public contracts therefore say nothing of ML-KEM-1024's values: not that a valid exchange
succeeds, nor that the two sides agree.

**What the P-384 parts mean: three levels.** rattle-p384 states what its functions compute at
three levels, proving the first outright and the other two from hypotheses that it does
**not** prove:

| Statement | Status |
|---|---|
| `public_key` and `ecdh` compute `public_key_rcb` and `ecdh_rcb` (rattle-p384's `p384/specs/Ecdh.antt`): its P-384 twin's key generation and ECDH, with the scalar multiple computed as the code computes it, a 4-bit window over the complete formulas of Renes, Costello and Batina (RCB) in projective coordinates | Proved, unconditionally |
| Those are the twin's own `public_key` and `ecdh` (`p384spec/specs/P384.antt`): SP 800-56A's key pair and CDH primitive with SEC 1's encodings and SP 800-186's validation, the scalar multiple computed by a 4-bit window over the affine group law | Proved, given `RcbLaws` (`p384/lemmas/Twin.antt`) |
| The twin's 4-bit window computes dQ as SEC 1 §2.2.1 defines it, Q added to itself d times | Proved, given `GroupLaws` (`p384spec/lemmas/Window.antt`, theorem `window-is-mul`): closure and associativity of the twin's affine addition on points of the curve |

`RcbLaws` asks more than the RCB paper proves. Renes, Costello and Batina (EUROCRYPT 2016,
ePrint 2015/1060) argue in §3, from Bosma and Lenstra's Theorem 2, that their addition law is
complete on curves with no point of order 2, such as P-384, and give its a = −3 form as
Algorithms 4 and 6. `RcbLaws` asks further that the chains as transcribed in rattle-p384
compute that law, that the results are in the twin's representation (X/Z and Y/Z the
canonical residues, or (0 : Y : 0) with Y ≠ 0 for the point at infinity), that every
coordinate is below p, and that the sum is a point of the curve (closure). rattle-p384's
evidence is 815 inputs on which both forms agree and 14 instances of the hypothesis's
conclusion, by `refl`, and an independent review's checks outside AnTT: evidence, not proof.

The contracts of `combine` and of the three exchange functions each have two clauses: `value`,
with `public_key_rcb` and `ecdh_rcb`, which holds unconditionally, and `twin`, of the form
`RcbLaws → …` with the twin's functions, which holds if `RcbLaws` does. (`alert`'s contract is
one clause.) No clause here assumes `GroupLaws`; it matters only to read the twin's answer as
SEC 1's dQ. [docs/DESIGN.md](docs/DESIGN.md) reads each requirement of the RFCs against the
code, and gives the contracts in full.

| Claim | Status | Where |
|---|---|---|
| `combine::client_share`: `(result, share.new, private.new) ≡ specs.client_share (public_key_rcb d) ek dk d`: if rattle-p384 refuses d, `InvalidEcdhSecret` with both outputs all zero; else `Success`, with `share` = Q ‖ ek and `private` = d ‖ dk, Q being d's public key | **Proved**; the `twin` clause, with the twin's `public_key`, given `RcbLaws` | `secp384r1mlkem1024/src/combine.rt`, `secp384r1mlkem1024/specs/Lib.antt` |
| `combine::server_respond`: `(result, server_share.new, shared.new) ≡ specs.server_respond (public_key_rcb y) (ecdh_rcb y (take 97 client_share)) accepted ct k`. That is: if y is refused, `InvalidEcdhSecret`; else if ECDH with the client's point fails, `InvalidEcdhShare`; else if `accepted` is false, `InvalidEncapsulationKey`, each with both outputs all zero; else `Success`, with `server_share` = Q' ‖ ct and `shared` = Z ‖ k | **Proved**; the `twin` clause given `RcbLaws` | the same |
| `combine::client_finish`: `(result, shared.new) ≡ specs.client_finish (public_key_rcb d) (ecdh_rcb d (take 97 server_share)) accepted k`, d being `take 48 private`: if ECDH with the server's point succeeds, `Success` with `shared` = Z ‖ k, or `InvalidDecapsulationKey` if `accepted` is false; if it fails, `InvalidEcdhSecret` if d is refused and `InvalidEcdhShare` if not; every failure with `shared` all zero | **Proved**; the `twin` clause given `RcbLaws` | the same |
| The three exchange functions: the same contracts, for some ML-KEM-1024 outputs of the right lengths (an existential: `(ek dk : List ℕ) × (length ek ≡ 1568) × ...`). So, with no condition on ML-KEM-1024: the P-384 halves, and the outcomes `InvalidEcdhSecret` and `InvalidEcdhShare` exactly when rattle-p384 refuses; the layout; every failure leaves the outputs all zero; `server_respond` never returns `InvalidDecapsulationKey`, nor `client_finish` `InvalidEncapsulationKey`, nor `client_share` either ML-KEM error, so `client_share` returns `Success` whenever rattle-p384 accepts its secret. They do not say that the existential values are ML-KEM-1024's outputs, nor that a valid exchange succeeds: a `server_respond` or `client_finish` that reported its ML-KEM error whenever P-384 succeeded would meet them | **Proved**; the `twin` clauses given `RcbLaws` | `secp384r1mlkem1024/src/lib.rt` |
| The local `ek`, `dk` and `ct` arrays hold the intended parts just before the ML-KEM-1024 calls: `ek ≡ drop 97 client_share`, `dk ≡ drop 48 private`, `ct ≡ drop 97 server_share` | **Checked by generated proof obligations**, not proved: each is a `prove!` before the ML-KEM-1024 call in `server_respond` and in `client_finish`, which Rattle's proof generator turns into a goal that must be met, but which is no part of any theorem (the threat model's ["What isn't claimed"](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL_DETAILS.md#what-isnt-claimed)); `client_share` passes `mlkem_seed` on unchanged, and needs none. That the calls receive those arrays, and that their outputs are forwarded to `combine`, is by inspection of the short bodies, and by the tests | `secp384r1mlkem1024/src/lib.rt` |
| `alert`: `result ≡ specs.alert outcome`: none, 80, 47, 47 and 80 as in the table above. The driver prints alerts only for failures, so `alert(Success)` is proved but never run | **Proved** | `secp384r1mlkem1024/src/lib.rt` |
| All of `secp384r1mlkem1024` is `#[total]` but the three exchange functions, which are `#[partial]` and `#[never_panics]` as rattle-mlkem's are (its SampleNTT loop has no proved bound): no panic, every index in bounds, no overflow | **Proved** | `secp384r1mlkem1024/` |
| `RcbLaws`, on which every `twin` clause rests: more than the RCB paper's theorem (the transcription, the representation, the bounds, closure) | **Not proved** (see rattle-p384's README) | rattle-p384 |
| `GroupLaws`, on which reading the twin's window as SEC 1's dQ rests; no clause here assumes it | **Not proved** (see rattle-p384's README) | rattle-p384 |
| The test driver, linked with the libraries, is a whole program whose MIR has no undefined behavior for any input and never panics (`#![never_panics]`), and whose executable refines that MIR: every fair run of the executable corresponds to a fair run of the MIR, unless the process is killed | **Proved**: the driver's verdict | `cli/` |
| What ML-KEM-1024 gives is FIPS 203's: its ek, dk, ciphertext and secret, so the ML-KEM halves of the shares and of the secret, and its acceptance of a key, which is FIPS 203 §7.2's for an encapsulation key, and for a decapsulation key FIPS 203 §7.3's narrowed by rattle-mlkem's stricter import policy (a coefficient of s or t not below q is rejected). And the three exchange functions pass ML-KEM-1024's outputs to `combine` unchanged | **Tested only** | `tests/` |
| The driver parses requests, prints answers, exits 2 at a malformed request and 1 at input that is not UTF-8 | **Tested only** | `tests/` |
| A failure leaves the outputs all zero | **Proved** (the contracts above), and not tested: the driver's buffers start at zero, and on a failure it prints only the outcome and the alert | |
| The code runs in constant time | **Not claimed** | |

### The tests

All run on the verified driver, and all pass. The counts are of driver requests or checks.
Each test reader asserts the counts and kinds of its vectors given here, so a smaller corpus
fails rather than passing with less coverage.

- `tests/vectors.py`, 2,785 requests (2,783 distinct): known answers assembled from the
  components' published vectors, since RFC 10024 publishes none. Each case pairs an
  ML-KEM-1024 vector with a P-384 one, and the hybrid must give their concatenation in RFC
  10024's order for this group, or the right outcome. 2,000 requests are compared with an
  answer known in full; 785, where the vectors do not give every byte, in part (the length and
  the bytes that they give), as said below.
  - NIST ACVP's ML-KEM-1024 keyGen (25), encapsulation (25, each also finished by the client)
    and decapsulation tests (10, five of them implicit rejection), paired with NIST CAVP's 25
    P-384 ECC CDH tests, which give the CAVS's public key, the IUT's key pair and their shared
    secret: these compare every byte of both shares and of the secret.
  - ACVP's key-check tests (10 and 10): the invalid keys must give `InvalidEncapsulationKey` or
    `InvalidDecapsulationKey`. For the valid ones the vectors give no ciphertext or `m`, so
    only the lengths and the P-384 parts of the outputs are compared.
  - The private key's range: d = 1 and n − 1 give the public keys G and −G (the point and the
    private state's first 48 bytes compared); d = 0, n, n + 1 and 2^384 − 1 give
    `InvalidEcdhSecret` from all three requests (14 requests).
  - The point's format octet: a point of 97 octets whose first octet is 00, 02, 03, 05, 06, 07
    or ff in place of 04, and nothing else wrong, gives `InvalidEcdhShare` on either side (14
    requests). Every Wycheproof point used here begins with 04.
  - Wycheproof's ECDH tests on secp384r1 with raw points, the 787 of 97 octets (the other 3
    cannot be in a share of this group), as the client's point and as the server's (1,574
    requests), including the 16 that fail validation (off the curve, 7 with a coordinate of p
    or more), which must give `InvalidEcdhShare`. As the server's secret, Wycheproof's private
    key has no public key in the vectors, so the server's own point is not compared there; all
    else is.
  - C2SP CCTV's 1,040 test cases of ML-KEM-1024 encapsulation keys that fail the modulus check
    (1,038 distinct keys) must give `InvalidEncapsulationKey`.
  - rattle-mlkem's stricter import of a decapsulation key, through the hybrid: a coefficient
    of s, or of t (with H(ek) recomputed), set to 3328 is accepted (the length and the ECDH
    half compared), and set to 3329 gives `InvalidDecapsulationKey` (4 requests).
  - 34 requests check the precedence: an invalid point before an invalid ML-KEM key on either
    side, and an invalid private key before both.

  This is the component cross-check: against the vectors that the components are tested with,
  rather than against their drivers, so that the expected values are published ones and the
  test needs nothing outside this repository.
- `tests/openssl.py`, 2,269 checks: interoperability with OpenSSL 3.5.5's SecP384r1MLKEM1024,
  driven through libcrypto's EVP API with ctypes, as OpenSSL's TLS code uses it. 25 rounds
  each way. OpenSSL as the client decapsulates the driver's server share to the same 80
  bytes; with a bit of the ciphertext flipped, its secret is 80 bytes, with the same ECDH half
  and another ML-KEM half (OpenSSL gives no seed for its key pair, so the exact value is not
  known there). OpenSSL as the server encapsulates to the driver's share, whose secret the
  driver's `finish` recovers; OpenSSL's own ML-KEM-1024 key pair from the driver's seed has the
  share's encapsulation key, and with a bit of OpenSSL's ciphertext flipped, the driver's
  secret is the same ECDH half followed by exactly the implicit-rejection secret that that
  OpenSSL key gives. Then the failures that OpenSSL can be asked about: it refuses CCTV's 1,040
  test cases as the driver does; and Wycheproof's 16 invalid points, each in place of a
  genuine point, in a client share make it refuse the share or fail to encapsulate, and in a
  server share whose ciphertext was encapsulated to its key pair make its decapsulation fail,
  where the driver gives `InvalidEcdhShare`. OpenSSL 3.5.5 gives and takes no raw private key
  for this group, so no private state moves between the two, and it cannot be asked about
  decapsulation keys or private scalars. A failure to set up an EVP
  context stops the test, so only the operations themselves can be the expected failures.
  This tests the key exchange alone: no TLS handshake, alert or key schedule runs.
- `tests/protocol.py`: the driver's protocol. 74 malformed requests (each field of each request
  short, long, empty, odd or not hex; fields missing or extra; stray spaces, tabs or carriage
  returns; unknown requests) each stop it with exit status 2 after it has answered the request
  before; a line that is not UTF-8 stops it with status 1; empty lines, upper-case hex and a
  missing final newline are accepted.

**Planted bugs.** By hand, each reverted (the patches are not in this repository). The proofs
here are all the default tactic's, so each failing build fails at the goal that the bug makes
false:

| Bug | Proof (`bazel build //secp384r1mlkem1024 //cli:hybridcli`) | Tests, on a build without proofs |
|---|---|---|
| 1. The server's share in X25519MLKEM768's order, ciphertext ‖ point (`combine::server_respond`) | **Fails**: `combine-server_respond`'s `returns`, and its `twin` clause | vectors 1,984 of 2,785 pass; OpenSSL 2,219 of 2,269 |
| 2. The encapsulation key taken from the start of the client's share, as if ML-KEM came first (`lib.rt`, a wrong offset of the same length) | **Fails**: the generated proof refuses `server_respond`'s `prove!` (a checked obligation, not a theorem) that ek is the bytes after the first 97 | vectors 1,984 of 2,785; OpenSSL 2,154 of 2,180 (every round with OpenSSL as the client fails, and is not checked further) |
| 3. The server ignores `ecdh`'s verdict on the client's point | **Fails**: `combine-server_respond`'s `returns` and `returns-then-not-accepted`, which no longer know that ECDH succeeded | vectors 2,746 of 2,785 (the 16 invalid points, the 16 precedence cases and the 7 wrong format octets, on the server); OpenSSL 2,253 of 2,269 |
| 4. The client's shared secret in X25519MLKEM768's order, ML-KEM ‖ ECDH (`combine::client_finish`) | **Fails**: `combine-client_finish`'s `returns`, and its `twin` clause | vectors 1,972 of 2,785; OpenSSL 2,219 of 2,269 |
| 5. The server passes `!accepted` to `combine`, inverting ML-KEM-1024's verdict on the key | **Passes**: no contract can name that verdict while ML-KEM-1024 has no functional contract | vectors 939 of 2,785; OpenSSL 1,114 of 2,180 |
| 6. The client blames the server for any ECDH failure, never checking its own secret | **Fails**: `combine-client_finish`'s `returns-then-not-ecdh`, and its `twin` clause | vectors 2,780 of 2,785 (the invalid private keys in `finish`); OpenSSL all 2,269 pass, since it cannot be asked |
| 7. The driver without its check that a field has the right length | **Fails**: under `#![never_panics]`, `text-unhex_array`'s goal that `copy_from_slice` cannot panic | (not run) |

## Layout

| Path | Contents |
|---|---|
| `secp384r1mlkem1024/src/lib.rt` | The public API, its contracts, and the calls into ML-KEM-1024 |
| `secp384r1mlkem1024/src/combine.rt` | The rest of each function: P-384, the checks, the layout; total, with exact contracts |
| `secp384r1mlkem1024/specs/Lib.antt` | What the contracts cite: RFC 10024 §4's outputs and outcomes, as functions of P-384's results and ML-KEM-1024's outputs, and the alert of each outcome |
| `secp384r1mlkem1024/proofs/` | The default tactic, which answers every goal |
| `cli/` | The test driver: a proved program, whose verdict covers the executable that the tests run |
| `tests/` | The known-answer, OpenSSL and protocol tests |
| `testdata/` | NIST ACVP and CAVP, Wycheproof and CCTV vectors, copied from the components, pinned in [SOURCES.md](SOURCES.md); `testdata/cctv/PROVENANCE.md` is our note on CCTV's file |
| `docs/DESIGN.md` | RFC 10024 (and RFC 9954, RFC 9846 and FIPS 203), requirement by requirement, against the code |

## Building and testing

Rattle publishes no binaries, so build its compiler from source. Clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
`../rattle`, check out commit `3237c1496`, and follow its
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md)
(an x86-64 Linux host with AVX2, rustup, GCC and GNU tools). In `../rattle/rattle`:

```sh
(cd ../antt && rustup target add x86_64-unknown-linux-musl)
./bootstrap.sh
```

It takes hours. Its build is reproducible, so `../rattle/rattle/build/rattle` should have
SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. Bazel fetches
[rattle-mlkem](https://github.com/mikekelly/rattle-mlkem) (at `da3d2c7`),
[rattle-p384](https://github.com/mikekelly/rattle-p384) (at `fb8bf19`) and
[rattle-sha3](https://github.com/mikekelly/rattle-sha3) itself, at the commits pinned in
`MODULE.bazel`.

Then, with [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //secp384r1mlkem1024 //cli:hybridcli   # exit 0: the proofs check, and the driver has its verdict
python3 -I tests/vectors.py bazel-bin/cli/hybridcli
python3 -I tests/openssl.py bazel-bin/cli/hybridcli 25 1   # rounds, seed; needs OpenSSL 3.5 or later
python3 -I tests/protocol.py bazel-bin/cli/hybridcli
```

From a clean output tree, that build took 5 min 11 s on 8 cores of this machine, nearly all of
it checking the proofs of Rattle's standard library and of the components. Checking this
crate's own theorem takes about 7 s, and the driver's theorem and verdict a few seconds more.
The driver it builds has SHA-256
`0a58c2710593969c7007b9588ee7de3926a4dff85b26a7011f40f67ba1c78b1f` for us, from a clean build
of this Git-pinned configuration (and from a fresh clone of it). The three test
scripts take about 5 s together, most of it P-384. Settings for one machine, such as `--jobs`,
go in an untracked `user.bazelrc`.

## What to trust

To believe the proved claims, read:

- the contracts in `secp384r1mlkem1024/src/lib.rt` and `secp384r1mlkem1024/src/combine.rt`,
  and the definitions they cite in `secp384r1mlkem1024/specs/Lib.antt` (`client_share`,
  `server_respond`, `client_finish`, `alert`), against RFC 10024 §4
  ([docs/DESIGN.md](docs/DESIGN.md) is our reading);
- what rattle-p384's README asks you to read for its claims: for the `value` clauses,
  `public_key_rcb` and `ecdh_rcb` and the definitions under them; for the `twin` clauses, its
  twin, `p384spec/specs/P384.antt`, and the statement of `RcbLaws`, which those clauses assume;
  and, to read the twin's scalar multiple as SEC 1's dQ, the statement of `GroupLaws`;
- the body of each of the three exchange functions, a few lines that give ML-KEM-1024 its
  inputs (slices that `prove!`s check, but that no theorem states) and pass its outputs to
  `combine`.

Nothing in `proofs/` needs reading, since AnTT checks it. Beyond that, the claims rest on
Rattle's [trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md),
which includes its front end, AnTT (with its built-in `nat` extension), and a model of x86 and
Linux, and on what the components claim, which their READMEs set out.

## Licences

This repository is under the MIT License ([LICENSE](LICENSE)), except for material from other
projects, which keeps its own licence. [NOTICE](NOTICE) lists the sources.

- `MODULE.bazel` and `.bazelrc` copy some of Rattle's settings, and those keep Rattle's
  Apache-2.0 licence ([third_party/rattle/LICENSE.txt](third_party/rattle/LICENSE.txt)), as
  their headers say.
- The test vectors keep their own terms: NIST's ACVP files come with NIST's notice
  ([third_party/acvp/NOTICE.txt](third_party/acvp/NOTICE.txt)), the CAVP vectors with NIST's
  distribution statement for data that is not Standard Reference Data
  ([third_party/nist/NOTICE.txt](third_party/nist/NOTICE.txt)), Wycheproof's are Apache-2.0
  ([third_party/wycheproof/LICENSE](third_party/wycheproof/LICENSE)), and CCTV's are CC0 1.0.
- `README.md` and `docs/DESIGN.md` cite the RFCs, which are the IETF Trust's, with short
  quotations, and FIPS 203.

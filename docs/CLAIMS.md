# Claims: what is proved, and what is only tested

The full statement of what this repository claims, with the status of each claim, the tests,
the planted bugs, and what a reader must trust. The [README](../README.md) summarizes it;
[DESIGN.md](DESIGN.md) reads each requirement of the RFCs against the code, and gives the
contracts in full.

The contracts state every byte of the shares, private state and shared secret and every
outcome as functions of the inputs, using rattle-p384's P-384 twin and rattle-mlkem's FIPS 203
twin. For honest peers with valid P-384 secrets, all three calls succeed and the ECDH bytes
agree. The 80-byte secrets agree if ML-KEM decapsulation recovers the encapsulated secret.

## What is proved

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

Each of the three exchange functions makes its one call into ML-KEM-1024 and passes the
outputs to a function of `secp384r1mlkem1024/src/combine.rt` that does the rest; those
functions take ML-KEM-1024's outputs as parameters, and their contracts fix every byte and the
outcome in terms of them. rattle-mlkem's contracts state those outputs by its FIPS 203 twin
(`fips`, its `fips203/specs/Fips203.antt`): `generate_1024` gives ML-KEM.KeyGen_internal's key
pair; `encapsulate_1024` returns FIPS 203 §7.2's check of the encapsulation key,
`Encaps_KeyCheck`, and when that is true the secret and ciphertext of ML-KEM.Encaps_internal;
`decapsulate_1024` returns rattle-mlkem's `specs.dk_accepted` (below) and when that is true the
secret of ML-KEM.Decaps_internal. So the public contracts here state ML-KEM-1024's values and
verdicts as the twin's. rattle-mlkem's own claims say what the twin is: reviewed line by line
against FIPS 203, so these are FIPS 203's values whenever SampleNTT finishes within 2^64 steps,
where the twin stops (rattle-mlkem's docs/CLAIMS.md and SPEC-REVIEW.md).

`specs.dk_accepted` is rattle-mlkem's import policy for a decapsulation key, stated precisely:
FIPS 203 §7.3's hash check, and the modulus check on dk's ŝ and on its t̂, as SymCrypt's import
checks; FIPS 203 does not check ŝ or t̂, so it accepts fewer keys than FIPS 203 does. The
contracts of `client_finish` use it for the client's verdict on its own key.

**What the P-384 parts mean.** The three exchange functions and the three functions of
`combine` each have three clauses. The `value` clauses use rattle-p384's `public_key_rcb` and
`ecdh_rcb` (its `p384/specs/Ecdh.antt`). The `affine` clauses state the same results using the
twin's `public_key` and `ecdh` (its `p384spec/specs/P384.antt`), directly and for every input.
The existing `twin` clauses retain their `RcbLaws →` prefix for compatibility. All three
clauses of each public exchange function use the FIPS 203 twin for the ML-KEM-1024 parts.

rattle-p384 at `32cf158` proves both sets of laws. Its `rcb-laws` covers the projective
formulas of Renes, Costello and Batina as transcribed, the representation of their results,
the bounds on coordinates and closure. Its `group-laws` proves closure and associativity of
the twin's affine addition on points of the curve. Thus its `window-is-mul-proved` identifies
the twin's 4-bit window with SEC 1 §2.2.1's dQ for such points and d below 2^384.

Before rattle-mlkem had contracts, the `value` and `twin` clauses of the exchange functions
bound ML-KEM-1024's outputs by an existential (some values of the right lengths);
each clause now implies the one that it replaced (`client_share-existential` and its siblings
in `secp384r1mlkem1024/lemmas/Exchange.antt`). [docs/DESIGN.md](DESIGN.md) reads each
requirement of the RFCs against the code, and gives the contracts in full.

| Claim | Status | Where |
|---|---|---|
| `combine::client_share`: `(result, share.new, private.new) ≡ specs.client_share (public_key_rcb d) ek dk d`: if rattle-p384 refuses d, `InvalidEcdhSecret` with both outputs all zero; else `Success`, with `share` = Q ‖ ek and `private` = d ‖ dk, Q being d's public key | **Proved**, including `affine` | `secp384r1mlkem1024/src/combine.rt`, `secp384r1mlkem1024/specs/Lib.antt` |
| `combine::server_respond`: `(result, server_share.new, shared.new) ≡ specs.server_respond (public_key_rcb y) (ecdh_rcb y (take 97 client_share)) accepted ct k`. That is: if y is refused, `InvalidEcdhSecret`; else if ECDH with the client's point fails, `InvalidEcdhShare`; else if `accepted` is false, `InvalidEncapsulationKey`, each with both outputs all zero; else `Success`, with `server_share` = Q' ‖ ct and `shared` = Z ‖ k | **Proved**, including `affine` | the same |
| `combine::client_finish`: `(result, shared.new) ≡ specs.client_finish (public_key_rcb d) (ecdh_rcb d (take 97 server_share)) accepted k`, d being `take 48 private`: if ECDH with the server's point succeeds, `Success` with `shared` = Z ‖ k, or `InvalidDecapsulationKey` if `accepted` is false; if it fails, `InvalidEcdhSecret` if d is refused and `InvalidEcdhShare` if not; every failure with `shared` all zero | **Proved**, including `affine` | the same |
| The three exchange functions: the same contracts, with ML-KEM-1024's values those of the FIPS 203 twin, through `specs.client_share_of`, `specs.server_respond_of` and `specs.client_finish_of` (`secp384r1mlkem1024/specs/Lib.antt`). `client_share`: `(result, share.new, private.new) ≡ specs.client_share (public_key_rcb d) ek dk d` for `(ek, dk) = fips.KeyGen_internal fips.ML_KEM_1024 (take 32 mlkem_seed) (drop 32 mlkem_seed)`. `server_respond`: `(result, server_share.new, shared.new) ≡ specs.server_respond (public_key_rcb y) (ecdh_rcb y (take 97 client_share)) (fips.Encaps_KeyCheck fips.ML_KEM_1024 ek) c K` for `ek = drop 97 client_share` and `(K, c) = fips.Encaps_internal fips.ML_KEM_1024 ek m`. `client_finish`: `(result, shared.new) ≡ specs.client_finish (public_key_rcb d) (ecdh_rcb d (take 97 server_share)) (dk_accepted fips.ML_KEM_1024 dk) (fips.Decaps_internal fips.ML_KEM_1024 dk (drop 97 server_share))` for `d = take 48 private` and `dk = drop 48 private`. So every byte written and every outcome is a function of the inputs: the layout; `InvalidEcdhSecret` and `InvalidEcdhShare` exactly when rattle-p384 refuses; `InvalidEncapsulationKey` exactly when P-384 succeeds and the client's key fails FIPS 203 §7.2's check; `InvalidDecapsulationKey` exactly when ECDH succeeds and rattle-mlkem's import refuses the client's key; every failure leaves the outputs all zero | **Proved** against both twins in the `affine` clauses | `secp384r1mlkem1024/src/lib.rt` |
| Each clause `value` and `twin` of the three exchange functions implies the existential clause of the same name that it replaced (`(ek dk : List ℕ) × (length ek ≡ 1568) × …`): the twin's key pair, ciphertext and secrets have those lengths (`client_share-existential`, `server_respond-existential`, `client_finish-existential`) | **Proved** | `secp384r1mlkem1024/lemmas/Exchange.antt`, `secp384r1mlkem1024/lemmas/Mlkem.antt` |
| The local `ek`, `dk` and `ct` arrays hold the intended parts of the inputs before the ML-KEM-1024 calls: the helpers `mlkem_part` and `decapsulation_key`, which copy them out, ensure `part.new ≡ drop 97 share.now` and `dk.new ≡ drop 48 private.now`. That the calls receive those arrays and that their outputs reach `combine` is no longer a matter of reading the bodies: the contracts above state the results in terms of the inputs | **Proved** (until this version, `prove!`s: obligations that the generated proof met, but no part of a theorem) | `secp384r1mlkem1024/src/lib.rt` |
| An honest exchange succeeds (`honest-exchange`): for any seed, any m and any two P-384 secrets that P-384 accepts, with public keys Q and Q' of 97 bytes, and ECDH that succeeds on both sides, giving Z to the server and Z' to the client, the right sides of the three contracts give: the client `Success`, its share Q ‖ ek and its state d ‖ dk, for (ek, dk) ML-KEM-1024's key pair from its seed; the server, given that share, `Success`, its share Q' ‖ c and the secret Z ‖ K, for (K, c) = ML-KEM.Encaps_internal(ek, m); the client, given that share, `Success` and the secret Z' ‖ ML-KEM.Decaps_internal(dk, c). Nothing is assumed of ML-KEM-1024: the key pair passes FIPS 203 §7.2's check (`keygen-ek-checked`) and rattle-mlkem's import (`keygen-dk-accepted`), for every seed. P-384's two functions are parameters, so it applies to all three clauses | **Proved** under the listed input and success conditions | `secp384r1mlkem1024/lemmas/Exchange.antt` |
| The two sides derive the same secret (`honest-agreement`): given the above, the client's secret equals the server's if Z' = Z and Decaps_internal(dk, c) = K | **Proved** for any public-key and ECDH functions satisfying the listed premises. The generic theorem takes both equalities as inputs | `secp384r1mlkem1024/lemmas/Exchange.antt` |
| `p384-exchange` gives two 97-byte public keys and one 48-byte secret. Each public key is the twin's output on its scalar. ECDH with the other public key succeeds on each side with that same secret. Both scalars must be valid. | **Proved** | `secp384r1mlkem1024/lemmas/Ecdh.antt` |
| `honest-affine` gives the three successes and exact bytes of `honest-exchange`, with Z' = Z, for a 48-byte client secret d and valid scalars d and y. No P-384 success or agreement premise remains. | **Proved** | `secp384r1mlkem1024/lemmas/Exchange.antt` |
| `honest-affine` also gives equality of the complete shared secrets if Decaps_internal(dk, c) = K for this key pair and ciphertext. ML-KEM recovery can fail, so there is no unconditional agreement claim. | **Proved, given ML-KEM recovery** | `secp384r1mlkem1024/lemmas/Exchange.antt` |
| The twin's ML-KEM-1024, of which the theorems above use: ByteEncode₁₂(ByteDecode₁₂(ByteEncode₁₂(F))) = ByteEncode₁₂(F) for every F (`ByteEncode12-idem`), so FIPS 203's modulus check passes on any ByteEncode₁₂ of k polynomials (`vec-codec12`); KeyGen_internal's ek passes §7.2's check and its dk rattle-mlkem's import; and the lengths of KeyGen_internal's, Encaps_internal's and Decaps_internal's outputs (1568 and 3168; 32 and 1568; 32) | **Proved** | `secp384r1mlkem1024/lemmas/Mlkem.antt` |
| `alert`: `result ≡ specs.alert outcome`: none, 80, 47, 47 and 80 as in the [table of outcomes](USAGE.md#outcomes-and-tls-alerts). The driver prints alerts only for failures, so `alert(Success)` is proved but never run | **Proved** | `secp384r1mlkem1024/src/lib.rt` |
| All of `secp384r1mlkem1024` is `#[total]`, the three exchange functions included, now that rattle-mlkem's functions are (its SampleNTT stops after 2^64 steps, as its twin does): every call returns, with no panic, every index in bounds, no overflow | **Proved** | `secp384r1mlkem1024/` |
| `RcbLaws` and the equivalence of the RCB functions to the twin | **Proved** | rattle-p384, `p384/lemmas/Laws.antt` and `Affine.antt` |
| `GroupLaws`, the window theorem and dG ≠ O for 1 ≤ d < n | **Proved** | rattle-p384, `p384/lemmas/Assoc.antt` |
| The test driver, linked with the libraries, is a whole program whose MIR has no undefined behavior for any input and never panics (`#![never_panics]`), and whose executable refines that MIR: every fair run of the executable corresponds to a fair run of the MIR, unless the process is killed | **Proved**: the driver's verdict | `cli/` |
| The FIPS 203 twin, which the contracts cite for ML-KEM-1024, says what FIPS 203 says, given inputs of the right sizes and SampleNTT finishing within 2^64 steps; so the ML-KEM halves of the shares and of the secret, and the verdict on an encapsulation key, are FIPS 203's, and the verdict on a decapsulation key is FIPS 203 §7.3's narrowed by rattle-mlkem's import policy (`dk_accepted`) | **Reviewed**, by rattle-mlkem (its SPEC-REVIEW.md), and tested here against NIST's ACVP vectors and OpenSSL | rattle-mlkem, `tests/` |
| The driver parses requests, prints answers, exits 2 at a malformed request and 1 at input that is not UTF-8 | **Tested only** | `tests/` |
| A failure leaves the outputs all zero, and a success writes every byte of them | **Proved** (the contracts above), and tested: `tests/zeroing.py` fills the outputs with ff first, through the driver's `-filled` requests, for every request of the known-answer test | `tests/zeroing.py` |
| The code runs in constant time | **Not claimed** | |

## The tests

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
- `tests/protocol.py`: the driver's protocol. 144 malformed requests (each field of each request
  and of its `-filled` form short, long, empty, odd or not hex; fields missing or extra; stray
  spaces, tabs or carriage returns; unknown requests) each stop it with exit status 2 after it
  has answered the request before; a line that is not UTF-8 stops it with status 1; empty
  lines, upper-case hex and a missing final newline are accepted.
- `tests/zeroing.py`, 2,785 pairs: what a failure leaves. Each request of `tests/vectors.py` is
  sent as it is and in its `-filled` form, for which the driver fills the outputs with the byte
  ff before the call and prints the outcome and every output after it. The 1,144 that fail, of
  every kind that each function returns, leave every output byte zero; the 1,641 that succeed
  write every output byte as the plain request did.

## Planted bugs

`tools/plant_bugs.py` plants each bug below, one at a time, in this checkout, builds
`//secp384r1mlkem1024 //cli:hybridcli` (every proof, and the driver's verdict), and restores
every file; it fails if any build accepts its bug. With `--tests` it also builds the driver
without proofs for each bug and runs the four test scripts on it: the last column, what the
tests alone would catch.

```sh
PLANT_BAZEL="bazel" python3 -I tools/plant_bugs.py --tests     # or a command that takes a CPU lock
```

Bugs 1 to 7 are the ones planted by hand before this version (their patches were not kept;
these are the script's). 8 and 9 are new bugs in the code; 10 and 11 state a contract wrongly,
to show that the contract is not vacuous; 12 and 13 change the code and `specs/` alike, so that
every contract still holds (checked by building each with `lemmas/Exchange.antt` set aside,
which then passes) and only the theorem about an exchange refuses them. The 21 December 2026
run refused all 13. The [23 December run](PROOFS.md) tested only the three new statements
(14–16). Those plants change no executable code, and we did not run the optional test
comparison on them.

| Bug | The build refuses it at | Tests, on a build without proofs |
|---|---|---|
| 1. The server's share in X25519MLKEM768's order, ciphertext ‖ point (`combine::server_respond`) | `combine-server_respond`'s `returns` and `returns-clause-twin` | vectors 1,984 of 2,785; OpenSSL 2,219 of 2,269; protocol 1 failure (the round trip in upper-case hex); zeroing passes |
| 2. The encapsulation key, and the ciphertext, taken from the start of the share, as if ML-KEM came first (`mlkem_part`, a wrong offset of the same length) | `mlkem_part`'s `returns`, now part of the theorem (before this version, a `prove!` that was not) | vectors 1,178 of 2,785; OpenSSL 2,104 of 2,180 (every round with OpenSSL as the client fails, and is not checked further); protocol 1 failure; zeroing passes |
| 3. The server ignores `ecdh`'s verdict on the client's point | `combine-server_respond`'s `returns-then-not-accepted` and `returns`, which no longer know that ECDH succeeded, and their `twin` clauses | vectors 2,746 of 2,785 (the 16 invalid points, the 16 precedence cases and the 7 wrong format octets, on the server); OpenSSL 2,253 of 2,269; protocol and zeroing pass |
| 4. The client's shared secret in X25519MLKEM768's order, ML-KEM ‖ ECDH (`combine::client_finish`) | `combine-client_finish`'s `returns` and `returns-clause-twin` | vectors 1,972 of 2,785; OpenSSL 2,219 of 2,269; protocol 1 failure; zeroing passes |
| 5. The server passes `!accepted` to `combine`, inverting ML-KEM-1024's verdict on the key | `server_respond`'s `returns` (clause `value`) and `returns-clause-twin`. Before this version it passed the proofs, since no contract could name the verdict | vectors 939 of 2,785; OpenSSL 1,114 of 2,180; protocol 1 failure; zeroing passes |
| 6. The client blames the server for any ECDH failure, never checking its own secret | `combine-client_finish`'s `returns-then-not-ecdh` and its `twin` clause | vectors 2,780 of 2,785 (the invalid private keys in `finish`); OpenSSL all 2,269 pass, since it cannot be asked; protocol and zeroing pass |
| 7. The driver without its check that a field has the right length | under `#![never_panics]`, `text-unhex_array`'s goal `copy_from_slice-allowed`, that `copy_from_slice` cannot panic | vectors and OpenSSL pass; protocol 42 failures; zeroing passes |
| 8. The client passes `!accepted` to `combine`, inverting ML-KEM-1024's verdict on its own key | `client_finish`'s `returns` and `returns-clause-twin` | vectors 1,965 of 2,785; OpenSSL 2,219 of 2,269; protocol 1 failure; zeroing passes |
| 9. A refused encapsulation key leaves the shared secret as it was (`combine::server_respond`) | `combine-server_respond`'s `returns-then-not-accepted` and its `twin` clause | vectors, OpenSSL and protocol pass; zeroing 1,045 failures, every request whose key is refused |
| 10. Stated: `client_finish`'s verdict on its key as FIPS 203 §7.3's hash check alone (`fips.Decaps_KeyCheck` for `dk_accepted` in `specs.client_finish_of`) | `client_finish`'s `returns` and `returns-clause-twin`, since rattle-mlkem's import is stricter; and `honest-exchange` and `client_finish-existential` | all pass: the code is unchanged |
| 11. Stated: `client_share`'s key pair from the seed read as z ‖ d (`specs.mlkem_keys`) | `client_share`'s `returns` and `returns-clause-twin`; and `honest-exchange` and `client_share-existential` | all pass: the code is unchanged |
| 12. Theorem: the server's share in X25519MLKEM768's order in `combine::server_respond` and in `specs.server_respond` alike, while the client still reads the point first | `honest-exchange` alone | as bug 1 |
| 13. Theorem: `client_share` keeps dk ‖ d, in `combine::client_share` and in `specs.client_share` alike, while `client_finish` reads d ‖ dk | `honest-exchange` alone | vectors 2,758 of 2,785; OpenSSL 2,219 of 2,269; protocol 1 failure; zeroing passes |
| 14. Stated in the six `affine` clauses only, substitute a different input for the secret or peer share | `returns-clause-affine` in all three public functions and all three `combine` functions, plus six failure branches in `combine` | Not run |
| 15. Stated in `p384-exchange`, use the client's own public key for the client's ECDH | `p384-exchange`, `Ecdh.antt:137`, client key in place of server key | Not run |
| 16. Stated in `honest-affine`, replace the client's seed with the server's randomness m while keeping the original expected key pair | `honest-affine`, `Exchange.antt:126`, m in place of seed | Not run |

## What to trust

To believe the proved claims, read:

- the contracts in `secp384r1mlkem1024/src/lib.rt` and `secp384r1mlkem1024/src/combine.rt`,
  and the definitions they cite in `secp384r1mlkem1024/specs/Lib.antt` (`client_share`,
  `server_respond`, `client_finish`, `alert`, and `mlkem_keys`, `client_share_of`,
  `server_respond_of`, `client_finish_of`), against RFC 10024 §4
  ([docs/DESIGN.md](DESIGN.md) is our reading);
- what rattle-p384's README asks you to read for its claims: for the `value` clauses,
  `public_key_rcb` and `ecdh_rcb` and the definitions under them. For the `affine` clauses read
  its twin, `p384spec/specs/P384.antt`, and the statement of `window-is-mul-proved` in
  `p384/lemmas/Assoc.antt`;
- what rattle-mlkem's docs/CLAIMS.md asks you to read for its claims: its FIPS 203 twin,
  `fips203/specs/Fips203.antt` (`KeyGen_internal`, `Encaps_KeyCheck`, `Encaps_internal`,
  `Decaps_internal`), against FIPS 203, and `dk_accepted` in `mlkem/specs/Lib.antt`;
- for the honest exchange, `p384-exchange` in `secp384r1mlkem1024/lemmas/Ecdh.antt` and
  `honest-affine` in `secp384r1mlkem1024/lemmas/Exchange.antt`. The latter uses the same `client_share_of`,
  `server_respond_of` and `client_finish_of` that the contracts cite.

Nothing in `proofs/` needs reading, since AnTT checks it. Beyond that, the claims rest on
Rattle's [trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md),
which includes its front end, AnTT (with its built-in `nat` extension), and a model of x86 and
Linux, and on what the components claim, which their READMEs set out.

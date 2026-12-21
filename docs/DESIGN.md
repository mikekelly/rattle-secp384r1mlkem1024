# Design: RFC 10024's SecP384r1MLKEM1024, requirement by requirement

This document goes through what RFC 10024 (with RFC 9954 and RFC 9846, which it cites, and FIPS
203) asks of an implementation of SecP384r1MLKEM1024, and says how `secp384r1mlkem1024/` meets
each requirement, and how sure that is: proved by a contract, checked by the generated proof
inside a function body (a `prove!`, which is no part of any theorem), or tested. It paraphrases the standards, with section numbers, and quotes only short phrases. The
texts that were read are listed, with their hashes, in `SOURCES.md`; the RFCs are Copyright (c)
the IETF Trust and the persons identified as the documents' authors.

The names below are those of `secp384r1mlkem1024/src/lib.rt` (the public API),
`secp384r1mlkem1024/src/combine.rt` (its total half) and `secp384r1mlkem1024/specs/Lib.antt`
(what the contracts cite, as `specs.NAME`). From rattle-p384 they cite `public_key_rcb` and
`ecdh_rcb` (`p384/specs/Ecdh.antt`), its specification of its code; `twin.public_key` and
`twin.ecdh` (`p384spec/specs/P384.antt`), its P-384 twin; and `RcbLaws`
(`p384/lemmas/Twin.antt`). Each of the four functions gives an Option: none when it refuses.

## The shape of the code

This repository follows rattle-x25519mlkem768. Each of the three exchange functions makes its
one call into ML-KEM-1024 and then hands everything to the function of the same name in
`combine.rt`:

```
client_share(seed, d, share, private) -> Outcome:
    generate_1024(seed, ek, dk)                         -- rattle-mlkem
    combine::client_share(ek, dk, d, share, private)    -- P-384 public_key, layout

server_respond(client_share, m, y, server_share, shared) -> Outcome:
    ek = client_share[97..1665]                          -- prove! { ek ≡ drop 97 client_share } (checked, not a theorem)
    accepted = encapsulate_1024(ek, m, ct, k)            -- rattle-mlkem
    combine::server_respond(accepted, ct, k, client_share, y, server_share, shared)
                                                         -- P-384 public_key and ecdh, layout

client_finish(private, server_share, shared) -> Outcome:
    dk = private[48..3216]; ct = server_share[97..1665]  -- prove! for each (checked, not a theorem)
    accepted = decapsulate_1024(dk, ct, k)               -- rattle-mlkem
    combine::client_finish(accepted, k, private, server_share, shared)
                                                         -- P-384 ecdh (and public_key if it fails)
```

The reason is that rattle-mlkem's functions have no functional contract yet, so a contract can
name what they gave only if it arrives as a parameter. The functions of `combine.rt` take
ML-KEM-1024's outputs as parameters, call rattle-p384 (whose `public_key` and `ecdh` have
functional contracts), and have contracts that fix every byte they write and the outcome:

```
combine::client_share   ensures (result, share.new, private.new)
                                  ≡ specs.client_share (public_key_rcb d) ek dk d
combine::server_respond ensures (result, server_share.new, shared.new)
                                  ≡ specs.server_respond (public_key_rcb y)
                                      (ecdh_rcb y (take 97 client_share)) accepted ct k
combine::client_finish  ensures (result, shared.new)
                                  ≡ specs.client_finish (public_key_rcb (take 48 private))
                                      (ecdh_rcb (take 48 private) (take 97 server_share)) accepted k
```

(with `.now` on each argument in the source), and each has a second clause, `twin`, which is
the same with `RcbLaws →` in front and the twin's `public_key` and `ecdh` in place of
`public_key_rcb` and `ecdh_rcb`.

The three exchange functions have the same contracts, with ML-KEM-1024's outputs bound by an
existential, since a caller cannot name them; for example

```
server_respond ensures value { (accepted : Bool) × (ct k : List ℕ) × (length ct ≡ 1568) × (length k ≡ 32)
                               × ((result, server_share.new, shared.new)
                                   ≡ specs.server_respond (public_key_rcb y)
                                       (ecdh_rcb y (take 97 client_share)) accepted ct k) }
               ensures twin  { RcbLaws → (accepted : Bool) × ... (the twin's functions) }
```

(The source writes each bound variable with its own `(name : List ℕ) ×`.) So the public
contracts pin down the P-384 parts as functions of the inputs, the layout, the outcomes that
P-384 decides, that every failure leaves the outputs all zero, and that no function returns an
outcome that is not its own. They say nothing of ML-KEM-1024's own values: not that the key
pair comes from the seed, nor that the ciphertext and secret come from the key and `m`, nor
whether a key was accepted. So they do not say that a valid exchange succeeds, nor that client
and server agree: a `server_respond` or `client_finish` that returned its side's ML-KEM error,
with zero outputs, whenever P-384 succeeds would meet them. (`client_share` has no ML-KEM
error: its contract makes it return `Success` whenever rattle-p384 accepts its secret, with
some ek and dk of the right lengths in place.) Nor do they promise termination: the exchange
functions are `#[partial]` and `#[never_panics]`, as rattle-mlkem's are. That the existential
values are what ML-KEM-1024 wrote follows from the contracts of `combine`, where they are
parameters, together with the short bodies that pass them on, which are read, not proved.

### What the P-384 parts mean: three levels

rattle-p384 states what its functions compute at three levels, and proves the first outright
and the other two from hypotheses that it does not prove:

| Statement | Status |
|---|---|
| `public_key` and `ecdh` compute `public_key_rcb` and `ecdh_rcb`, for every input: the P-384 twin's key generation and ECDH (SP 800-56A's key pair and CDH primitive, SEC 1's encodings, SP 800-186's validation), with the scalar multiple computed as the code computes it, a 4-bit window over the RCB formulas in projective coordinates | Proved, unconditionally |
| Those are the twin's own `public_key` and `ecdh`, whose scalar multiple is computed by a 4-bit window over the twin's affine group law | Proved, given `RcbLaws` (`p384/lemmas/Twin.antt` there), which is not proved |
| The twin's 4-bit window computes dQ as SEC 1 §2.2.1 defines it, Q added to itself d times | Proved, given `GroupLaws` (`p384spec/lemmas/Window.antt` there: closure and associativity of the twin's affine addition on points of the curve; the theorem is `window-is-mul`), which is not proved |

`RcbLaws` is more than the RCB paper's theorem. Renes, Costello and Batina (EUROCRYPT 2016,
ePrint 2015/1060) show in §3, from Bosma and Lenstra's Theorem 2, that their addition law is
complete on curves with no point of order 2, such as P-384, and give its a = −3 form as
Algorithms 4 and 6. `RcbLaws` asks further that the chains as transcribed in rattle-p384
compute that law, that their results are in the twin's representation (Z ≠ 0 with X/Z and
Y/Z the canonical residues of the sum, or (0 : Y : 0) with Y ≠ 0 for the point at infinity),
that every coordinate is below p, and that the sum is a point of the curve, which is closure
of the group law. rattle-p384's evidence is 815 inputs on which both forms give the same
answers and 14 instances of the hypothesis's conclusion, all by `refl`, and an independent
review's checks outside AnTT; that is evidence, not proof.

The contracts of `combine` and of the three exchange functions each have two clauses: a
`value` clause, with `public_key_rcb` and `ecdh_rcb`, which holds unconditionally, and a `twin`
clause, `RcbLaws → …` with the twin's `public_key` and `ecdh`, which holds if `RcbLaws` does.
(`alert`'s contract is one clause.) No clause here assumes `GroupLaws`: it matters only to read
the twin's answer as SEC 1's dQ. So wherever this repository says that the P-384 parts are
SP 800-56A's, it means the `twin` clause, and, for the scalar multiple to be SEC 1's dQ,
`GroupLaws` too.

The `prove!`s in `server_respond` and `client_finish` state that the local arrays `ek`, `dk`
and `ct` hold the intended parts of the inputs just before the ML-KEM-1024 call
(`client_share` passes `mlkem_seed` on unchanged, and needs none). That is checked by the
generated proof, which must meet each `prove!` as a goal, but it is not a theorem: Rattle's
threat model (`rattle/docs/THREAT_MODEL_DETAILS.md`, "What isn't claimed") says that a
`prove!` is a hint for the generated proof and no part of any theorem, since only the untrusted
generator turns it into a goal. Moving each slice into a helper whose contract states it would
make it one. That the calls receive those arrays, and that their outputs are what reaches
`combine`, is by inspection of each body, a few lines long, and by the tests (planted bug 5 in
[CLAIMS.md](CLAIMS.md#planted-bugs) inverts `accepted` there, and passes the proofs).

### When rattle-mlkem has functional contracts

rattle-mlkem's FIPS 203 twin (`fips203/specs/Fips203.antt`) defines `KeyGen_internal`,
`Encaps_internal`, `Encaps_KeyCheck`, `Decaps_KeyCheck` and `Decaps_internal`, and
rattle-mlkem is proving its kernels against it; its public functions have no functional
contract yet. Once `generate_1024`, `encapsulate_1024` and `decapsulate_1024` have contracts
in those terms, the existentials can be replaced by the twin's values with no change to
`specs/` or `combine.rt`, as rattle-x25519mlkem768's DESIGN.md shows for its group. For
`client_finish`, the acceptance of a decapsulation key would have to include rattle-mlkem's
stricter import policy (below), unless that changes.

## RFC 10024 §4.1, the client's share

For this group, §4.1 makes the client's key_exchange value its secp384r1 ephemeral share, the
uncompressed point of RFC 9846 §4.3.8.2 (97 bytes), followed by the ML-KEM-1024 encapsulation
key (1568 bytes), 1665 bytes in all. ECDHE comes first, unlike X25519MLKEM768, whose order §4.1
notes is reversed, for historical reasons.

RFC 9846 §4.3.8.2 encodes the point as the octet 4 followed by x and y, each in 48 octets,
big-endian, padded with zeros. rattle-p384's `public_key` writes exactly that (SEC 1's encoding,
in its twin). `client_share(mlkem_seed, ecdh_secret, share, private)`: on `Success`, the
public contract says `share.new ≡ q ++ ek` with `public_key_rcb ecdh_secret ≡ some q` (or the
twin's `public_key`, given `RcbLaws`), for some `ek` with `length ek ≡ 1568`. That this `ek` is
what `generate_1024` wrote follows from `combine::client_share`'s contract, where `ek` is a
parameter, and the body that passes it on.
Planted bugs 1 and 4 put the server's share and the shared secret in X25519MLKEM768's order;
each fails the build.

**The P-384 secret.** RFC 9846 §7.4.2 points to SP 800-56A for key generation, which draws the
secret from [1, n − 1]; rattle-p384's `public_key` refuses any other value, and returns false
(its specification `none`). The secret is the caller's randomness, so `client_share` reports a
refused one as an outcome, `InvalidEcdhSecret`, with `share` and `private` all zero, rather
than panic or reduce it modulo n (which would bias it). A caller that draws uniformly from
[1, n − 1] never sees it. Tested with d = 0, n, n + 1 and 2^384 − 1 (refused) and d = 1 and
n − 1 (accepted, with the public keys G and −G).

`mlkem_seed` is d ‖ z of FIPS 203's ML-KEM.KeyGen_internal (Algorithm 16), so `ek` and `dk`
are that algorithm's outputs for that randomness: rattle-mlkem's `generate_1024`, tested here
against NIST's ACVP keyGen vectors through the hybrid (`tests/vectors.py`).

### What the client keeps

`private` is `[u8; 3216]`, d ‖ dk: the 48-octet P-384 secret, then the 3168-byte decapsulation
key, in the order of the share. The contract says `private.new ≡ d ++ dk`. A byte array rather
than a struct, as in rattle-x25519mlkem768: a TLS stack can store, move and wipe it as it does
key material, and its layout is part of the contract, so `client_finish` can state which bytes
it reads. OpenSSL 3.5.5 exports no raw private key for this group, so there is no other layout
to follow. Either way it is private, handshake-local state, not a wire format: a successful
import does not show that it belongs to the handshake at hand, nor catch every corruption, so
the caller keeps it with its share, and wipes it once that share has been consumed or
abandoned, including when a HelloRetryRequest with a `key_share` extension replaces it; after a
HelloRetryRequest without one, the retried ClientHello repeats the share, so its state is kept
(RFC 9846 §4.2.2, §4.3.8). RFC 9846 §4.3.8 also forbids reusing a key share for several
connections.

## RFC 10024 §4.2, the server's share

§4.2 makes the server's key_exchange value, for this group, its secp384r1 ephemeral share,
encoded as the client's is, followed by the ML-KEM ciphertext from encapsulating to the
client's encapsulation key (1568 bytes), 1665 bytes in all.

`server_respond(client_share, m, ecdh_secret, server_share, shared)`: the encapsulation key is
`drop 97 client_share` (the `prove!` before the call, checked by the generated proof but not a
theorem), and on `Success` the public contract
says `server_share.new ≡ q ++ ct`, q being the server's public key and `ct` some list of 1568
bytes; `combine::server_respond`'s contract, where `ct` is a parameter, and the body that
passes on what `encapsulate_1024` wrote, make it that ciphertext. Planted bug 2 takes the encapsulation key from the start of the
share instead, and the generated proof refuses its `prove!`. `m` is the randomness of ML-KEM.Encaps_internal
(Algorithm 17). A refused server secret gives `InvalidEcdhSecret`, an internal error.

**The encapsulation key check.** §4.2 requires the server to perform FIPS 203 §7.2's
encapsulation key check and to abort with illegal_parameter if it fails. rattle-mlkem's
`encapsulate_1024` performs that check (§7.2's modulus check; its type check is the array's
size) and returns false if it fails. `combine::server_respond` then returns
`InvalidEncapsulationKey`, unless P-384 failed first, and `alert(InvalidEncapsulationKey) ≡
some 47`, illegal_parameter. Proved, by `combine::server_respond`'s contract, where `accepted`
is a parameter. Tested: CCTV's 1,040 test cases and ACVP's 5 invalid keys fail, ACVP's valid
ones pass; OpenSSL refuses CCTV's 1,040 too.

**Lengths, and malformed messages.** §4.2 requires the client to check that the ciphertext's
length matches the group, and to abort with illegal_parameter if not. Here the lengths are in
the types: the ciphertext is the last 1568 bytes of `server_share: [u8; 1665]`, and the
client's share is `[u8; 1665]` too. So the TLS caller checks the length of the key_exchange
value that it parsed, before it can call, and sends illegal_parameter if it is wrong (for a
client share this is FIPS 203 §7.2's type check, and RFC 9846 §4.3.8.2's fixed point length,
both covered by §4.2). That is distinct from a message that cannot be parsed at all: RFC 9846
§6 answers that with decode_error, and keeps illegal_parameter for a message that parses but is
semantically invalid, as a key_exchange value of the wrong length for its group is.

**Other decapsulation failures.** §4.2 aborts the connection with internal_error if ML-KEM
decapsulation fails for any other reason. rattle-mlkem's `decapsulate_1024` returns false if
the decapsulation key fails FIPS 203 §7.3's hash check, or if it holds a coefficient of s or t
that is not below q: a policy that rattle-mlkem takes from SymCrypt, stricter than FIPS 203,
which checks only the key's length and hash. `combine::client_finish` then returns
`InvalidDecapsulationKey`, and `alert(InvalidDecapsulationKey) ≡ some 80`, internal_error. A
key that `client_share` made always passes; failing it means that the client's state was
damaged. Tested both ways: ACVP's 5 keys with a modified H, and keys with a coefficient of s,
or of t with H recomputed, of 3328 (accepted) and 3329 (`InvalidDecapsulationKey`).

**Implicit rejection.** A ciphertext that does not decrypt is not a failure: ML-KEM's implicit
rejection produces a shared secret without reporting a ciphertext error. If the peers then
derive different secrets, their handshake traffic keys differ, and the handshake will
ordinarily fail when the client cannot authenticate the first encrypted server record,
EncryptedExtensions (RFC 9846 §4.4.1), which it answers with bad_record_mac (§5.2).
`client_finish` does not branch on it.

**The ECDHE part.** §4.2 requires both sides to process the ECDHE part as RFC 9846 §4.3.8.2
says, with all its validity checks, and to abort with illegal_parameter if that fails. For
secp384r1, §4.3.8.2 requires each peer to validate the other's point: that it is not the point
at infinity, that x and y are in range, and that (x, y) is on the curve; it needs no subgroup
check (the cofactor is 1). rattle-p384's `ecdh` does all of this to the received 97 octets
(the first octet 4, x and y below p, on the curve; the point at infinity has no such
encoding), as its specification's `decode_point` says, and returns false if any fails, as it
does if the result is the point at infinity. `combine` then returns `InvalidEcdhShare`, and
`alert(InvalidEcdhShare) ≡ some 47`, illegal_parameter. The public contracts state this
unconditionally: the outcome is `InvalidEcdhShare` exactly when the party's own secret is
accepted and `ecdh_rcb` (or, given `RcbLaws`, the twin's `ecdh`) refuses. Planted bug 3, which
ignores `ecdh`'s result, fails the build. Tested: Wycheproof's 16 points that fail validation
(7 with a coordinate of p or more), on each side, and OpenSSL rejects the same 32.

## RFC 10024 §4.3, the shared secret

§4.3 makes the shared secret of this group the ECDHE shared secret followed by the ML-KEM
shared secret, 48 + 32 = 80 bytes. The ECDHE shared secret is the x-coordinate of the shared
point as an octet string, as RFC 9846 §7.4.2 defines it: SP 800-56A's ECC CDH primitive, the
x-coordinate in the field's fixed length, whose leading zeros "MUST NOT be truncated".

On `Success`, `server_respond`'s contract says `shared.new ≡ z ++ k` with
`ecdh_rcb y (take 97 client_share) ≡ some z`, and `client_finish`'s says `shared.new ≡ z ++ k`
with `ecdh_rcb (take 48 private) (take 97 server_share) ≡ some z`, for some `k` of length 32:
what ML-KEM-1024 gave, by `combine`'s contracts, where `k` is a parameter, and the bodies that
pass it on. rattle-p384 writes z as 48 octets, leading zeros kept (SEC 1's field
element encoding in its twin). Plain concatenation, with no length fields, as RFC 9954 §3.3
has it; `++` on lists of bytes is exactly that.

§4.3 also requires both sides to abort with illegal_parameter if the ECDHE calculation of
RFC 9846 §7.4.2 fails; its all-zero check is for X25519. For P-384, SP 800-56A's CDH primitive
fails if the result is the point at infinity, which `ecdh` reports (it cannot happen for a
valid secret and a valid point of this prime-order curve, but rattle-p384 does not prove that),
and it is `InvalidEcdhShare` here.

### Precedence, and what a failure leaves

In choosing the outcome, the party's own P-384 secret is judged first, then the peer's point,
then ML-KEM-1024's verdict; the ML-KEM call has already run. RFC 10024 does not say which
failure to report when several occur, so this is a local policy. It puts the outcomes that
P-384's contracts decide before ML-KEM-1024's, so that the public contracts state them without
a condition on ML-KEM-1024. It does not put every fault of the party's own first: a refused
P-384 secret (internal_error) comes before an invalid peer point (illegal_parameter), but an
invalid peer point comes before a refused decapsulation key, so `client_finish` with both
returns `InvalidEcdhShare` (illegal_parameter). `client_finish` tells its own fault from the server's only when ECDH
fails, by computing its public key then, so the success path costs one scalar multiplication.
Planted bug 6, which skips that check, fails the build. Tested: the 16 invalid points with
CCTV's invalid keys, and with a decapsulation key whose H is modified; and an invalid private
key with both.

Every outcome but `Success` leaves the outputs all zero: `share` (1665) and `private` (3216)
from `client_share`, `server_share` (1665) and `shared` (80) from `server_respond`, `shared`
from `client_finish` (proved: the specification's other cases; not tested, since the driver's
buffers start at zero and on a failure it prints only the outcome and the alert, not the
buffers). So a caller that ignored the
outcome would get zeros, not a secret or a partial share. The temporaries are a different
matter (see the [deployment notes](USAGE.md#deployment-notes)).

## Randomness: RFC 9954 §2 and §3.2, FIPS 203 §3.3

RFC 9954 §2 forbids reusing randomness in the generation of KEM ciphertexts, and §3.2 requires
the key_exchange values of different algorithms to be generated independently. RFC 10024 §6
adds that the client recovers the encapsulation randomness `m` exactly, so whatever `m`
reveals about the generator's other outputs is exposed to the client; and that a passive
attacker with a quantum computer can recover the ECDH secret, which should still come from a
cryptographically secure generator.

FIPS 203 §3.3 asks more of a module that implements ML-KEM: the sampling of the randomness for
key generation and encapsulation is performed by the cryptographic module, the internal,
derandomized interfaces should not be offered to applications other than for testing, every
invocation takes a fresh string of random bytes from an approved RBG with a security strength
of at least 256 bits for ML-KEM-1024, and intermediate values are destroyed as soon as they are
no longer needed (the seed (d, z) may be kept, as sensitive as a decapsulation key).

The API here is deterministic: `m`, `mlkem_seed` and the P-384 secrets are the caller's, and
`client_share` and `server_respond` call FIPS 203's internal interfaces. None of these
requirements can be enforced by a function of its inputs, and the code leaves copies of
secrets on its stack. So this library, like rattle-mlkem and rattle-p384, is a component for
building a module, which must draw the randomness and destroy the intermediates; it is not a
module itself. RFC 10024 §5 notes that for this group FIPS requires the ECDHE implementation,
which comes first, to be certified, not the ML-KEM one. The [deployment notes](USAGE.md#deployment-notes) state
these requirements for callers.

## Side channels: RFC 10024 §6

§6 encourages implementations that resist side-channel attacks, especially remote ones.
Rattle makes no claim about timing, and neither does this repository; nothing here checks the
machine code. In this crate's source the operations are byte copies and branches on the
components' verdicts (rattle-p384's results, and ML-KEM-1024's acceptance of a key), each of
which leads to an abort; `client_finish` computes its own public key only after ECDH has
failed, which an attacker who sent an invalid point already knows; no branch is on whether a
ciphertext was genuine. The components' READMEs describe their own: rattle-p384 keeps its
sources' branch-free shape on secret data and branches on it only on the bits that it returns
(a valid secret, a result at infinity), and has read the machine code of its field
operations, point formulas and scalar multiplication; rattle-mlkem compares ciphertexts in
decapsulation by accumulating XOR differences with no early exit and selects the
implicit-rejection secret by mask and blend, and has read those parts of its machine code;
and, inherited from SymCrypt, its import of a malformed decapsulation key returns early at the
first coefficient of s that is not below q.

## Not covered

- The other groups of RFC 10024 (X25519MLKEM768 is rattle-x25519mlkem768; SecP256r1MLKEM768
  is not done), negotiation, the framing of key shares in TLS messages, and the TLS key
  schedule into which the 80-byte secret goes (RFC 9954 §3.3). The OpenSSL tests exercise the
  key exchange alone, with no TLS handshake.
- Sharing a component's key_exchange value between groups of one ClientHello, which RFC 9954
  §3.2 allows (for example secp384r1 offered alone, with the same point as in
  SecP384r1MLKEM1024): a caller can pass the same P-384 secret to `client_share` and use
  rattle-p384 for the other group, but nothing here tests that use.
- `RcbLaws`, the `twin` clauses' premise, and `GroupLaws`, on which reading the twin's window
  as SEC 1's dQ rests: rattle-p384's to prove.
- FIPS 140 validation: nothing here establishes module compliance.

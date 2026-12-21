# rattle-secp384r1mlkem1024

SecP384r1MLKEM1024, the hybrid key exchange of
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) §4 for TLS 1.3 (NamedGroup 0x11ED):
P-384 ECDH and ML-KEM-1024 side by side, their shares and their secrets concatenated, ECDHE
first. It is written in [Rattle](https://github.com/anthropics/rattle), a Rust dialect whose
programs carry machine-checked proofs, checked by its proof assistant AnTT. The code is written
from the RFC, after its sibling
[rattle-x25519mlkem768](https://github.com/mikekelly/rattle-x25519mlkem768), on two other
Rattle libraries: [rattle-p384](https://github.com/mikekelly/rattle-p384)'s P-384 ECDH and
[rattle-mlkem](https://github.com/mikekelly/rattle-mlkem)'s ML-KEM-1024.

RFC 10024 registers this group as "Recommended: N" (§7.3); its sibling X25519MLKEM768 is the
recommended one.

**Status.** Research code, not audited. Constant time is not claimed. It is a component for
building a cryptographic module, not a module, and nothing here establishes FIPS compliance.
Read the [claims](docs/CLAIMS.md) before relying on it.

## At a glance

- **Proved**: the library passes Rattle's proof check and declares no axioms, and so do its
  components. Its contracts state where each part of the shares and of the shared secret lies
  and how long it is, each outcome and its TLS alert, and that every failure leaves the outputs
  all zero; no panic, every index in bounds, no overflow.
- **Proved**, unconditionally: the P-384 parts are rattle-p384's specification of its code
  (`public_key_rcb`, `ecdh_rcb`). **Proved, given `RcbLaws`**, a hypothesis that rattle-p384
  states and does **not** prove: they are its P-384 twin's key generation and ECDH (SP 800-56A,
  SEC 1, SP 800-186). Reading the twin's scalar multiple as SEC 1's dQ rests on a second
  hypothesis, `GroupLaws`, also **not proved**; no clause here assumes it.
- **Proved** (the driver's verdict): the test driver, linked with the libraries, is a whole
  program whose MIR has no undefined behavior for any input and never panics, and whose
  executable refines that MIR, under Rattle's threat model. That executable is the one that the
  tests run.
- **Checked by generated proof obligations**, not proved: that ML-KEM-1024 is given the right
  slices of the shares and of the private state.
- **Tested only**: everything about ML-KEM-1024's values. It has no functional contract yet,
  so the public contracts say only that some value of the right length is there: not that it is
  ML-KEM-1024's output, nor that a valid exchange succeeds, nor that the two sides agree. One of
  the seven planted bugs (an inverted ML-KEM verdict) passes the proofs and is caught only by
  the tests.
- **Tests**: 2,785 known-answer requests assembled from NIST ACVP and CAVP, Wycheproof and
  C2SP CCTV vectors (RFC 10024 publishes none); 2,269 interoperability checks against OpenSSL
  3.5.5's SecP384r1MLKEM1024, both ways; 74 malformed requests to the driver. All pass. The key
  exchange alone is tested: no TLS handshake, alert or key schedule runs.
- **Not claimed**: that the code runs in constant time.

The exact statements, with each qualification, are in [docs/CLAIMS.md](docs/CLAIMS.md).

## Quick start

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
[rattle-p384](https://github.com/mikekelly/rattle-p384) (at `86aa436`),
[rattle-sha3](https://github.com/mikekelly/rattle-sha3) (at `74185fa`) and
[rattle-sha2](https://github.com/mikekelly/rattle-sha2) (at `917a2f2`, which rattle-p384's ECDSA
uses) itself, at the commits pinned in `MODULE.bazel`. This development state takes
[rattle-mlkem](https://github.com/mikekelly/rattle-mlkem) from a checkout beside this one,
`../rattle-mlkem-roadmap`, at commit `fbf0383` (whose public functions are proved against its
FIPS 203 twin), by a `local_path_override`; that becomes a pinned commit on GitHub when it is
published.

Then, with [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //secp384r1mlkem1024 //cli:hybridcli   # exit 0: the proofs check, and the driver has its verdict
python3 -I tests/vectors.py bazel-bin/cli/hybridcli
python3 -I tests/openssl.py bazel-bin/cli/hybridcli 25 1   # rounds, seed; needs OpenSSL 3.5 or later
python3 -I tests/protocol.py bazel-bin/cli/hybridcli
```

A successful run: the build exits 0, and each test script exits 0 after one summary line,

```
2785 requests (2783 distinct), all passed: 2000 compared with an answer known in full, 785 in part
OpenSSL 3.5.5 ...: 25 rounds each way, and 1040 + 32 failures; 2269 of 2269 checks agree
74 malformed requests each stopped the driver with exit status 2; 3 well-formed edge cases and 1 input error; 0 failures
```

(the "failures" of the second line are the invalid keys and points that both sides must refuse;
its first words are the version string of the OpenSSL found).

From a clean output tree, that build took 5 min 11 s on 8 cores at the previous pins, nearly
all of it checking the proofs of Rattle's standard library and of the components. Checking this
crate's own theorem takes about 7 s, and the driver's theorem and verdict a few seconds more.
The driver it builds has SHA-256
`eece95de77e8ac39912d0e2c76d1394bff3007d854da48ebf232f662d07c818c` for us, at these pins. The
three test scripts take about 5 s together, most of it P-384. Settings for one machine, such as `--jobs`,
go in an untracked `user.bazelrc`.

## Using it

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

`client_share` gives the client's key_exchange value, Q ‖ ek, and the private state that it
keeps; `server_respond` gives the server's, Q' ‖ ct, and the 80-byte shared secret, Z ‖ K;
`client_finish` gives the client the same secret. The functions are deterministic: the caller
supplies all randomness, fresh and independent for every handshake, checks the lengths of what
it parsed, and on any outcome but `Success` aborts with the alert that `alert` gives (or, from
`client_share`, draws a new secret).

[docs/USAGE.md](docs/USAGE.md) describes each function, the
[outcomes and their TLS alerts](docs/USAGE.md#outcomes-and-tls-alerts), and the
[deployment notes](docs/USAGE.md#deployment-notes): randomness, wiping, side channels, and why
this is a component and not a module. `cli/hybridcli` is a test program, which prints private
states and shared secrets by design; its line protocol is described at the head of
`cli/src/main.rt`.

## Documentation

| Document | Contents |
|---|---|
| [docs/CLAIMS.md](docs/CLAIMS.md) | [What is proved](docs/CLAIMS.md#what-is-proved), with the full table of claims and the hypotheses `RcbLaws` and `GroupLaws`; [the tests](docs/CLAIMS.md#the-tests), with their counts; the [planted bugs](docs/CLAIMS.md#planted-bugs); and [what to trust](docs/CLAIMS.md#what-to-trust) |
| [docs/USAGE.md](docs/USAGE.md) | The API, the outcomes and their TLS alerts, and the deployment notes |
| [docs/DESIGN.md](docs/DESIGN.md) | RFC 10024 (and RFC 9954, RFC 9846 and FIPS 203), requirement by requirement, against the code, with the contracts in full |
| [SOURCES.md](SOURCES.md) | The test vectors and the standards: URLs, commits and hashes |
| [NOTICE](NOTICE) | Third-party material and its licences |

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
| `docs/` | The claims, the usage notes and the design, as listed above |

## Related projects

- [rattle-crypto](https://github.com/mikekelly/rattle-crypto): the index of these verified
  Rattle libraries.
- [rattle-p384](https://github.com/mikekelly/rattle-p384) (P-384 ECDH) and
  [rattle-mlkem](https://github.com/mikekelly/rattle-mlkem) (ML-KEM-1024), the two components,
  and [rattle-sha3](https://github.com/mikekelly/rattle-sha3), which rattle-mlkem uses.
- [rattle-x25519mlkem768](https://github.com/mikekelly/rattle-x25519mlkem768): the sibling
  hybrid group of RFC 10024, the recommended one, which this repository follows.

## License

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
- `README.md` and the files of `docs/` cite the RFCs, which are the IETF Trust's, with short
  quotations, and FIPS 203.

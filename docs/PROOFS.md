# Reproducing the hybrid exchange proofs

On 23 December 2026 the full build at `5cba606` checked the library and the driver's
verdict. The P-384 clauses at `3358cd4` use the component's unconditional `affine` clauses.
The new [P-384 lemma](../secp384r1mlkem1024/lemmas/Ecdh.antt) and
[exchange theorem](../secp384r1mlkem1024/lemmas/Exchange.antt) use the same twin as those
clauses. [DESIGN.md](DESIGN.md#an-honest-exchange) explains why generated points suffice.

Use Rattle `3237c1496` as in the [quick start](../README.md#quick-start). Its compiler
SHA-256 was `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.
[MODULE.bazel](../MODULE.bazel) pins P-384 at `32cf158`, ML-KEM at `fbf0383`, SHA-2 at
`917a2f2` and SHA-3 at `74185fa`. Only the P-384 pin changed for these proofs.
The run used Bazel in batch mode, one job and a shared disk cache.

```sh
bazel build //...
sha256sum bazel-bin/cli/hybridcli
python3 -I tests/vectors.py bazel-bin/cli/hybridcli
python3 -I tests/openssl.py bazel-bin/cli/hybridcli 25 1
python3 -I tests/protocol.py bazel-bin/cli/hybridcli
python3 -I tests/zeroing.py bazel-bin/cli/hybridcli
```

The driver SHA-256 remained `ec244b8ef0726e2b8a95e90a7cc8a47bfc6516259327b5406d665151b36a6822`.
Both revisions passed all 2,785 vector requests (2,000 compared in full), 2,269 OpenSSL 3.5.5
checks and the protocol suite (144 malformed requests, three valid edge cases and one input
error). All 2,785 zeroing cases passed, including 1,144 failures with every output byte zero.

For the three new [plants](CLAIMS.md#planted-bugs), start from a clean checkout after the
successful build. Each invocation edits the statement in place, builds the library and driver
and restores the files. Use the script in the revision containing these instructions.

```sh
python3 -I tools/plant_bugs.py --no-baseline 14-stated-affine-inputs
python3 -I tools/plant_bugs.py --no-baseline 15-stated-ecdh-peer
python3 -I tools/plant_bugs.py --no-baseline 16-stated-honest-seed
bazel build //...
```

"""Plants bugs, one at a time, and checks that the build refuses each.

    python3 -I tools/plant_bugs.py [--list] [--no-baseline] [--tests] [ID ...]

Each plant changes the code (or, for the rows marked "stated", a contract; for the rows marked
"theorem", the code and specs/ alike, so that the contracts still hold) so that it is still
memory-safe but does something other than RFC 10024 or the FIPS 203 twin says. For each, the
script builds //secp384r1mlkem1024 and //cli:hybridcli, which checks every proof and gives the
driver its verdict, and records whether the build refused it and the first places that it
names. A plant that the build accepts is a failure of this check, and the script exits 1.

With --tests, it also builds the driver without proofs (`proved = False` in cli/BUILD.bazel)
for each plant and runs the four test scripts on it, and records their summary lines: what the
tests alone would have caught.

Every file is restored before the next plant, and on any exit. The files that it changes must
have no uncommitted changes. It builds in this checkout, so no other Bazel output base is made.
Build logs go to PLANT_LOGS (default: a new temporary directory). PLANT_BAZEL is the command
that runs Bazel here (default `bazel`), for example a wrapper that takes a CPU lock:

    PLANT_BAZEL="env SLICE_LOCK_WAIT=14400 /path/to/slice-lock 26-31 -- bazel" python3 -I tools/plant_bugs.py

docs/CLAIMS.md has the table of what each plant breaks and where the build refused it.
"""

import os
import re
import shlex
import subprocess
import sys
import tempfile
import time

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
TARGETS = ["//secp384r1mlkem1024", "//cli:hybridcli"]
LIB = "secp384r1mlkem1024/src/lib.rt"
COMBINE = "secp384r1mlkem1024/src/combine.rt"
SPECS = "secp384r1mlkem1024/specs/Lib.antt"
ECDH = "secp384r1mlkem1024/lemmas/Ecdh.antt"
EXCHANGE = "secp384r1mlkem1024/lemmas/Exchange.antt"
DRIVER = "cli/src/main.rt"
CLI_BUILD = "cli/BUILD.bazel"

SERVER_ORDER = (COMBINE,
                "    let (front, back) = server_share.split_at_mut(97);\n"
                "    front.copy_from_slice(&public);\n    back.copy_from_slice(ct);",
                "    let (front, back) = server_share.split_at_mut(1568);\n"
                "    front.copy_from_slice(ct);\n    back.copy_from_slice(&public);", 1)

# (id, [(file, old, new, occurrence of old to change, 1-based)], what it breaks)
PLANTS = [
    ("1-server-share-order", [SERVER_ORDER],
     "combine::server_respond: the server's share in X25519MLKEM768's order, ciphertext ‖ point"),
    ("2-mlkem-part-from-start", [
        (LIB, "    part.copy_from_slice(share.split_at(97).1);",
         "    part.copy_from_slice(share.split_at(1568).0);", 1)],
     "mlkem_part: the encapsulation key (and the ciphertext) taken from the start of the share, "
     "as if ML-KEM came first"),
    ("3-server-ignores-ecdh", [
        (COMBINE, "    if !p384::ecdh(ecdh_secret, &peer, &mut z) {",
         "    if !p384::ecdh(ecdh_secret, &peer, &mut z) && false {", 1)],
     "combine::server_respond: the server ignores ecdh's verdict on the client's point"),
    ("4-client-secret-order", [
        (COMBINE,
         "    let (front, back) = shared.split_at_mut(48);\n    front.copy_from_slice(&z);\n"
         "    back.copy_from_slice(k);",
         "    let (front, back) = shared.split_at_mut(32);\n    front.copy_from_slice(k);\n"
         "    back.copy_from_slice(&z);", 2)],
     "combine::client_finish: the client's shared secret in X25519MLKEM768's order, ML-KEM ‖ ECDH"),
    ("5-server-verdict-inverted", [
        (LIB, "combine::server_respond(accepted,", "combine::server_respond(!accepted,", 1)],
     "server_respond: ML-KEM-1024's verdict on the client's key inverted on its way to combine"),
    ("6-client-blames-server", [
        (COMBINE, "        if !p384::public_key(&ecdh_secret, &mut public) {",
         "        if false && !p384::public_key(&ecdh_secret, &mut public) {", 1)],
     "combine::client_finish: the client blames the server for any ECDH failure, never checking "
     "its own secret"),
    ("7-driver-no-length-check", [
        (DRIVER, "        if bytes.len() != N {\n            return None;\n        }\n", "", 1)],
     "the driver without its check that a field has the right length"),
    ("8-client-verdict-inverted", [
        (LIB, "combine::client_finish(accepted,", "combine::client_finish(!accepted,", 1)],
     "client_finish: ML-KEM-1024's verdict on the client's key inverted on its way to combine"),
    ("9-failure-not-zeroed", [
        (COMBINE, "        *shared = [0u8; 80];\n        return Outcome::InvalidEncapsulationKey;",
         "        return Outcome::InvalidEncapsulationKey;", 1)],
     "combine::server_respond: a refused encapsulation key leaves the shared secret as it was"),
    ("10-stated-dk-fips-check", [
        (SPECS, "    (dk_accepted ML_KEM_1024 (drop 48 private))", "    (Decaps_KeyCheck ML_KEM_1024 (drop 48 private))", 1),
        (SPECS, "from Rattle.fips203.specs.Fips203 use Decaps_internal,",
         "from Rattle.fips203.specs.Fips203 use Decaps_KeyCheck, Decaps_internal,", 1)],
     "stated: client_finish's contract (specs.client_finish_of) with FIPS 203 §7.3's hash check "
     "alone for rattle-mlkem's import (dk_accepted)"),
    ("11-stated-seed-halves", [
        (SPECS, "mlkem_keys seed = KeyGen_internal ML_KEM_1024 (take 32 seed) (drop 32 seed)",
         "mlkem_keys seed = KeyGen_internal ML_KEM_1024 (drop 32 seed) (take 32 seed)", 1)],
     "stated: client_share's contract (specs.mlkem_keys) with the seed read as z ‖ d"),
    ("12-theorem-server-order", [
        SERVER_ORDER,
        (SPECS, "  cond accepted (Success, q ++ ct, z ++ k)", "  cond accepted (Success, ct ++ q, z ++ k)", 1)],
     "theorem: the server's share in X25519MLKEM768's order in the code and in specs/ alike, so "
     "that the contracts hold; the client then reads the wrong bytes"),
    ("13-theorem-private-order", [
        (COMBINE,
         "    let (front, back) = private.split_at_mut(48);\n    front.copy_from_slice(ecdh_secret);\n"
         "    back.copy_from_slice(dk);",
         "    let (front, back) = private.split_at_mut(3168);\n    front.copy_from_slice(dk);\n"
         "    back.copy_from_slice(ecdh_secret);", 1),
        (SPECS, "client_share (some q) ek dk d = (Success, q ++ ek, d ++ dk)",
         "client_share (some q) ek dk d = (Success, q ++ ek, dk ++ d)", 1)],
     "theorem: client_share keeps dk ‖ d, in the code and in specs/ alike, so that the contracts "
     "hold; client_finish reads d ‖ dk"),
    ("14-stated-affine-inputs", [
        (COMBINE, "(twin.public_key ecdh_secret.now) ek.now", "(twin.public_key dk.now) ek.now", 2),
        (COMBINE, "(take 97 client_share.now)) accepted ct.now", "(take 97 ct.now)) accepted ct.now", 3),
        (COMBINE, "(take 97 server_share.now)) accepted k.now", "(take 97 private.now)) accepted k.now", 3),
        (LIB, "client_share_of twin.public_key mlkem_seed.now ecdh_secret.now",
         "client_share_of twin.public_key mlkem_seed.now mlkem_seed.now", 2),
        (LIB, "server_respond_of twin.public_key twin.ecdh client_share.now",
         "server_respond_of twin.public_key twin.ecdh m.now", 2),
        (LIB, "client_finish_of twin.public_key twin.ecdh private.now server_share.now",
         "client_finish_of twin.public_key twin.ecdh private.now private.now", 2)],
     "stated: only the six affine clauses use the wrong private key or peer input"),
    ("15-stated-ecdh-peer", [
        (ECDH, "(ecdh d q' ≡ some z)", "(ecdh d q ≡ some z)", 1)],
     "stated: the client derives the same bytes using its own public key"),
    ("16-stated-honest-seed", [
        (EXCHANGE, "client_share_of twin.public_key seed d ≡ (Success, q ++",
         "client_share_of twin.public_key m d ≡ (Success, q ++", 1)],
     "stated: the same client share and state result if the seed is replaced with m"),
]

ERROR_LINE = re.compile(r"^(error|ERROR)|-->|^\s+goal ")
TESTS = [
    ("vectors", ["tests/vectors.py"]),
    ("openssl", ["tests/openssl.py", None, "25", "1"]),
    ("protocol", ["tests/protocol.py"]),
    ("zeroing", ["tests/zeroing.py"]),
]


def bazel():
    return shlex.split(os.environ.get("PLANT_BAZEL", "bazel"))


def build(log, targets):
    start = time.time()
    with open(log, "w") as f:
        rc = subprocess.call(bazel() + ["build"] + targets, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT)
    with open(log) as f:
        lines = [l.rstrip("\n") for l in f if ERROR_LINE.search(l)]
    return rc, time.time() - start, lines


def run_tests(log):
    """Builds the driver without proofs, and runs each test script on it: their last lines."""
    path = os.path.join(ROOT, CLI_BUILD)
    with open(path, encoding="utf-8") as f:
        original = f.read()
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(original.replace("    whole_program = True,\n", "    whole_program = True,\n    proved = False,\n", 1))
        rc, _, _ = build(log, ["//cli:hybridcli"])
    finally:
        with open(path, "w", encoding="utf-8") as f:
            f.write(original)
    if rc != 0:
        return [f"the build without proofs failed (exit {rc})"]
    binary = os.path.join(ROOT, "bazel-bin/cli/hybridcli")
    out = []
    for name, args in TESTS:
        argv = [sys.executable, "-I", os.path.join(ROOT, args[0])] + [binary if a is None else a for a in args[1:]]
        if len(args) == 1:
            argv.append(binary)
        proc = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True)
        lines = (proc.stdout + proc.stderr).strip().splitlines()
        out.append(f"{name} (exit {proc.returncode}): {lines[-1] if lines else ''}")
    return out


def nth_index(text, old, n):
    at = -1
    for _ in range(n):
        at = text.find(old, at + 1)
        if at < 0:
            return -1
    return at


def plant(edits):
    """Applies the edits, and returns the original text of each file that they change."""
    originals = {}
    for path, old, new, n in edits:
        full = os.path.join(ROOT, path)
        if path not in originals:
            with open(full, encoding="utf-8") as f:
                originals[path] = f.read()
        with open(full, encoding="utf-8") as f:
            text = f.read()
        at = nth_index(text, old, n)
        if at < 0:
            restore(originals)
            raise LookupError(f"the text to change is not in {path} (occurrence {n}); update the plant")
        with open(full, "w", encoding="utf-8") as f:
            f.write(text[:at] + new + text[at + len(old):])
    return originals


def restore(originals):
    for path, text in originals.items():
        with open(os.path.join(ROOT, path), "w", encoding="utf-8") as f:
            f.write(text)


def main(argv):
    if "--list" in argv:
        for pid, _, what in PLANTS:
            print(f"{pid:28} {what}")
        return 0
    baseline = "--no-baseline" not in argv
    tests = "--tests" in argv
    ids = [a for a in argv if not a.startswith("--")]
    plants = [p for p in PLANTS if not ids or p[0] in ids]
    unknown = set(ids) - {p[0] for p in PLANTS}
    if unknown:
        print("unknown plants: " + ", ".join(sorted(unknown)))
        return 2
    files = sorted({e[0] for p in plants for e in p[1]} | ({CLI_BUILD} if tests else set()))
    if subprocess.call(["git", "diff", "--quiet", "HEAD", "--"] + files, cwd=ROOT) != 0:
        print("uncommitted changes in " + " ".join(files) + "; commit or set them aside first")
        return 2
    logs = os.environ.get("PLANT_LOGS") or tempfile.mkdtemp(prefix="secp384r1mlkem1024-plants-")
    os.makedirs(logs, exist_ok=True)

    if baseline:
        rc, secs, lines = build(os.path.join(logs, "baseline.log"), TARGETS)
        print(f"baseline: exit {rc} ({secs:.0f} s)")
        if rc != 0:
            print("\n".join(lines[:20]))
            return 2

    accepted = []
    for pid, edits, what in plants:
        try:
            originals = plant(edits)
        except LookupError as e:
            print(f"{pid}: {e}")
            return 2
        try:
            rc, secs, lines = build(os.path.join(logs, pid + ".log"), TARGETS)
            results = run_tests(os.path.join(logs, pid + ".tests.log")) if tests else []
        finally:
            restore(originals)
        verdict = "refused" if rc != 0 else "ACCEPTED"
        if rc == 0:
            accepted.append(pid)
        print(f"{pid}: {verdict} ({secs:.0f} s): {what}")
        for l in lines[:6]:
            print("    " + l.strip()[:220])
        for l in results:
            print("    tests: " + (l if len(l) <= 220 else l[:150] + " … " + l[-60:]))
        sys.stdout.flush()

    print(f"{len(plants) - len(accepted)} of {len(plants)} plants refused; logs in {logs}")
    return 1 if accepted else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

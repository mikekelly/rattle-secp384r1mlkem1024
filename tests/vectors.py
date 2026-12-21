"""Known answers for SecP384r1MLKEM1024, assembled from the components' published vectors.

    python3 -I tests/vectors.py bazel-bin/cli/hybridcli

RFC 10024 publishes no test vectors, and a SecP384r1MLKEM1024 vector made by some
implementation would test against that implementation. So each case here pairs an ML-KEM-1024
vector with a P-384 one, both published with their answers, and the hybrid must give their
concatenation in RFC 10024 §4's order for this group (ECDHE first), or the outcome that §4.2
and §4.3 ask for. Most requests are compared with an answer known in full, byte for byte; the
others, where the vectors do not give every byte (listed below), are compared in part: the
length and the bytes that the vectors do give. The summary line counts each kind. That checks
the composition (layout, offsets, order, which input goes to which component, the checks and
their outcomes) against independent truth, and the components once more.

- NIST ACVP ML-KEM-1024 (testdata/acvp/), paired by index with NIST CAVP's 25 P-384 ECC CDH
  tests (testdata/cavp/), each of which has the CAVS's public key QCAVS, the IUT's key pair
  (dIUT, QIUT) and their shared secret ZIUT:
  - keyGen (25): `client d‖z dIUT` gives QIUT‖ek and dIUT‖dk;
  - encapsulation (25): `server QCAVS‖ek m dIUT` gives QIUT‖c and ZIUT‖K, and `finish` with
    dIUT‖dk gives ZIUT‖K back;
  - decapsulation (10): `finish` gives ZIUT‖K, K being the implicit-rejection secret for the 5
    modified ciphertexts;
  - decapsulationKeyCheck (10): the 5 keys with a modified H give `invalid-decapsulation-key`
    (internal_error); the 5 valid ones give Success, and only the length and the first 48
    bytes, ZIUT, are compared (these vectors have no ciphertext, so the ML-KEM half is unknown);
  - encapsulationKeyCheck (10): the 5 invalid keys give `invalid-encapsulation-key`
    (illegal_parameter); the 5 valid ones give Success, and only the lengths and the P-384
    halves, QIUT and ZIUT, are compared (these vectors have no m).
- The private key's range, with ACVP's first encapsulation test: d = 1 and d = n − 1 are
  accepted, with the public keys G and −G (only the point and the private state's first 48
  bytes are compared, since the seed is not a vector's); d = 0, n, n + 1 and 2^384 − 1 give
  `invalid-ecdh-secret` (internal_error) from `client`, `server` and `finish` alike.
- The point's format octet: CAVP's first QCAVS with its first octet 00, 02, 03, 05, 06, 07 or
  ff in place of 04, so 97 octets that fail only that check (02 and 03 are SEC 1's compressed
  forms, 06 and 07 its hybrid ones), as the client's point and as the server's: each gives
  `invalid-ecdh-share` (illegal_parameter). Every Wycheproof point here begins with 04.
- Wycheproof's ECDH tests on secp384r1 with raw points (787, those of 97 octets), with ACVP's
  first ML-KEM-1024 encapsulation test: as the client's point, `server` gives ?‖c and Z‖K, of
  which all but the server's own point is compared (Wycheproof gives no public key for its
  private one), or `invalid-ecdh-share` (illegal_parameter) for the 16 points that fail
  validation (off the curve; 7 with a coordinate of p or more); as the server's point,
  `finish` gives Z‖K in full, or the same outcome.
- C2SP CCTV's 1,040 test cases of ML-KEM-1024 encapsulation keys that fail the modulus check
  (1,038 distinct keys): `server` gives `invalid-encapsulation-key`.
- rattle-mlkem's import policy, stricter than FIPS 203 §7.3, through the hybrid: ACVP's first
  encapsulation test's decapsulation key with its first coefficient of s, or of t (with H(ek)
  recomputed, so that the hash check passes), set to 3328 gives Success (the length and the
  ECDH half compared), and set to 3329 gives `invalid-decapsulation-key` (internal_error).
- Precedence: the party's own P-384 secret is judged first, then the peer's point, then
  ML-KEM's verdict. Wycheproof's 16 invalid points with CCTV's invalid keys give
  `invalid-ecdh-share` from `server`, and with a decapsulation key whose H is modified, from
  `finish`; an invalid private key with an invalid point and an invalid ML-KEM key gives
  `invalid-ecdh-secret` from both.
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
from driver import CT, INVALID_DK, INVALID_EK, INVALID_SECRET, INVALID_SHARE, N, POINT  # noqa: E402

# P-384's base point G, and −G = (Gx, p − Gy), from rattle-p384's twin (SP 800-186 §3.2.1.4).
P = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
GX = 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7
GY = 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f
G = "04" + GX.to_bytes(48, "big").hex() + GY.to_bytes(48, "big").hex()
MINUS_G = "04" + GX.to_bytes(48, "big").hex() + (P - GY).to_bytes(48, "big").hex()
BAD_SCALARS = [0, N, N + 1, 2 ** 384 - 1]


class Suite:
    def __init__(self):
        self.cases = []

    def exact(self, name, request, want):
        """A request whose whole answer is known."""
        self.cases.append((name, request, want, lambda have: have == want, True))

    def check(self, name, request, want, test):
        """A request of whose answer only a part is known, which `test` checks."""
        self.cases.append((name, request, want, test, False))

    def summary(self, failures):
        whole = sum(1 for case in self.cases if case[4])
        distinct = len({case[1] for case in self.cases})
        verdict = "all passed" if not failures else f"{len(failures)} failed"
        return (f"{len(self.cases)} requests ({distinct} distinct), {verdict}: {whole} compared with an "
                f"answer known in full, {len(self.cases) - whole} in part")

    def run(self, binary):
        got = driver.answers(binary, [request for _, request, _, _, _ in self.cases])
        failures = [(name, want, have) for (name, _, want, test, _), have in zip(self.cases, got)
                    if not test(have)]
        for name, want, have in failures[:10]:
            print(f"FAIL {name}\n  want {want[:72]}\n  got  {have[:72]}")
        return failures


def parts(have, first, second):
    """The two fields of an answer, if they have these lengths in bytes, else None."""
    fields = have.split()
    if len(fields) != 2 or len(fields[0]) != 2 * first or len(fields[1]) != 2 * second:
        return None
    return fields


def acvp_cases(suite, mlkem, cdh):
    by_function = {}
    for function, t in mlkem:
        by_function.setdefault(function, []).append(t)
    for i, t in enumerate(by_function["keyGen"]):
        c = cdh[i % len(cdh)]
        suite.exact(f"ACVP keyGen {t['tcId']}, CAVP {c['count']}", f"client {t['d']}{t['z']} {c['d']}",
                    f"{c['qiut']}{t['ek']} {c['d']}{t['dk']}")
    for i, t in enumerate(by_function["encapsulation"]):
        c = cdh[i % len(cdh)]
        name = f"ACVP encapsulation {t['tcId']}, CAVP {c['count']}"
        suite.exact(name + " (server)", f"server {c['qcavs']}{t['ek']} {t['m']} {c['d']}",
                    f"{c['qiut']}{t['c']} {c['z']}{t['k']}")
        suite.exact(name + " (finish)", f"finish {c['d']}{t['dk']} {c['qcavs']}{t['c']}", f"{c['z']}{t['k']}")
    for i, t in enumerate(by_function["decapsulation"]):
        c = cdh[i % len(cdh)]
        suite.exact(f"ACVP decapsulation {t['tcId']} ({t['reason']}), CAVP {c['count']}",
                    f"finish {c['d']}{t['dk']} {c['qcavs']}{t['c']}", f"{c['z']}{t['k']}")
    for i, t in enumerate(by_function["decapsulationKeyCheck"]):
        c = cdh[i % len(cdh)]
        name = f"ACVP decapsulationKeyCheck {t['tcId']} ({t['reason']})"
        request = f"finish {c['d']}{t['dk']} {c['qcavs']}{'00' * CT}"
        if t["testPassed"]:
            suite.check(name, request, f"80 bytes starting {c['z']}",
                        lambda have, z=c["z"]: len(have) == 160 and have.startswith(z))
        else:
            suite.exact(name, request, INVALID_DK)
    for i, t in enumerate(by_function["encapsulationKeyCheck"]):
        c = cdh[i % len(cdh)]
        name = f"ACVP encapsulationKeyCheck {t['tcId']} ({t['reason']})"
        request = f"server {c['qcavs']}{t['ek']} {'00' * 32} {c['d']}"
        if t["testPassed"]:
            def test(have, c=c):
                p = parts(have, driver.SERVER_SHARE, driver.SHARED)
                return p is not None and p[0].startswith(c["qiut"]) and p[1].startswith(c["z"])
            suite.check(name, request, f"{c['qiut'][:16]}… {c['z'][:16]}…", test)
        else:
            suite.exact(name, request, INVALID_EK)
    return by_function


def scalar_cases(suite, enc, c):
    """The private key's range, on each side."""
    seed = "00" * 64
    for name, d, q in (("1", 1, G), ("n - 1", N - 1, MINUS_G)):
        suite.check(f"client with d = {name}", f"client {seed} {driver.scalar(d)}", f"{q[:16]}…",
                    lambda have, q=q, d=d: (parts(have, driver.CLIENT_SHARE, driver.PRIVATE) is not None
                                            and have.startswith(q) and have.split()[1].startswith(driver.scalar(d))))
    for name, d in zip(("0", "n", "n + 1", "2^384 - 1"), BAD_SCALARS):
        suite.exact(f"client with d = {name}", f"client {seed} {driver.scalar(d)}", INVALID_SECRET)
        suite.exact(f"server with d = {name}", f"server {c['qcavs']}{enc['ek']} {enc['m']} {driver.scalar(d)}",
                    INVALID_SECRET)
        suite.exact(f"finish with d = {name}", f"finish {driver.scalar(d)}{enc['dk']} {c['qcavs']}{enc['c']}",
                    INVALID_SECRET)


def wycheproof_cases(suite, enc):
    """Each Wycheproof point, once as the client's to a server and once as the server's to a
    client, with ACVP's encapsulation test `enc` for the ML-KEM half."""
    for t in driver.wycheproof_p384():
        name = f"Wycheproof P-384 {t['tcId']} {','.join(t['flags'])}"
        request = f"server {t['public']}{enc['ek']} {enc['m']} {t['private48']}"
        if t["result"] == "invalid":
            suite.exact(name + " (server)", request, INVALID_SHARE)
        else:
            def test(have, t=t):
                p = parts(have, driver.SERVER_SHARE, driver.SHARED)
                return p is not None and p[0][2 * POINT:] == enc["c"] and p[1] == t["shared"] + enc["k"]
            suite.check(name + " (server)", request, f"…{enc['c'][:16]}… {t['shared']}{enc['k']}", test)
        suite.exact(name + " (finish)", f"finish {t['private48']}{enc['dk']} {t['public']}{enc['c']}",
                    INVALID_SHARE if t["result"] == "invalid" else t["shared"] + enc["k"])


def set_coefficient(encoded, index, value):
    """ByteEncode12: coefficient i is the 12 bits at bit 12 i, little-endian."""
    out = bytearray(encoded)
    for b in range(12):
        byte, shift = divmod(12 * index + b, 8)
        out[byte] = (out[byte] & ~(1 << shift)) | (((value >> b) & 1) << shift)
    return bytes(out)


def key_import_cases(suite, enc, c):
    """rattle-mlkem's import of a decapsulation key also rejects a coefficient of s or t that is
    not below q = 3329; the hybrid reports that as `invalid-decapsulation-key`."""
    dk = bytes.fromhex(enc["dk"])
    dk_pke, ek, h, z = dk[:1536], dk[1536:3104], dk[3104:3136], dk[3136:]
    assert hashlib.sha3_256(ek).digest() == h and len(dk) == driver.DK
    share = f"{c['qcavs']}{enc['c']}"
    for value in (3328, 3329):
        bad_s = set_coefficient(dk_pke, 0, value) + ek + h + z
        ek_t = set_coefficient(ek[:1536], 0, value) + ek[1536:]
        bad_t = dk_pke + ek_t + hashlib.sha3_256(ek_t).digest() + z
        for name, key in ((f"s[0][0] = {value}", bad_s), (f"t[0][0] = {value}, H(ek) recomputed", bad_t)):
            request = f"finish {c['d']}{key.hex()} {share}"
            if value < 3329:
                suite.check(f"key import, {name}", request, f"80 bytes starting {c['z']}",
                            lambda have, z=c["z"]: len(have) == 160 and have.startswith(z))
            else:
                suite.exact(f"key import, {name}", request, INVALID_DK)


def build():
    """Every case, in the order in which they are sent."""
    suite = Suite()
    cdh = driver.cavp_p384()
    mlkem = driver.acvp_mlkem1024()
    by_function = acvp_cases(suite, mlkem, cdh)
    enc, c = by_function["encapsulation"][0], cdh[0]
    scalar_cases(suite, enc, c)
    wycheproof_cases(suite, enc)

    # Encapsulation keys that fail the modulus check.
    bad_eks = driver.cctv_modulus1024()
    for i, ek in enumerate(bad_eks):
        suite.exact(f"CCTV modulus 1024, line {i + 1}", f"server {c['qcavs']}{ek} {enc['m']} {c['d']}", INVALID_EK)

    key_import_cases(suite, enc, c)

    # A wrong format octet on a point of the right length.
    for octet in ("00", "02", "03", "05", "06", "07", "ff"):
        point = octet + c["qcavs"][2:]
        suite.exact(f"format octet {octet} (server)", f"server {point}{enc['ek']} {enc['m']} {c['d']}", INVALID_SHARE)
        suite.exact(f"format octet {octet} (finish)", f"finish {c['d']}{enc['dk']} {point}{enc['c']}", INVALID_SHARE)

    # The party's own secret first, then the peer's point, then ML-KEM's verdict.
    bad_points = [t for t in driver.wycheproof_p384() if t["result"] == "invalid"]
    bad_dk = next(t for f, t in mlkem if f == "decapsulationKeyCheck" and not t["testPassed"])
    for i, t in enumerate(bad_points):
        suite.exact(f"precedence, Wycheproof {t['tcId']} and CCTV modulus line {i + 1}",
                    f"server {t['public']}{bad_eks[i]} {enc['m']} {t['private48']}", INVALID_SHARE)
        suite.exact(f"precedence, Wycheproof {t['tcId']} and ACVP {bad_dk['tcId']}",
                    f"finish {t['private48']}{bad_dk['dk']} {t['public']}{enc['c']}", INVALID_SHARE)
    t = bad_points[0]
    suite.exact("precedence, d = n, an invalid point and an invalid encapsulation key",
                f"server {t['public']}{bad_eks[0]} {enc['m']} {driver.scalar(N)}", INVALID_SECRET)
    suite.exact("precedence, d = 0, an invalid point and an invalid decapsulation key",
                f"finish {driver.scalar(0)}{bad_dk['dk']} {t['public']}{enc['c']}", INVALID_SECRET)
    return suite


def main():
    binary = sys.argv[1]
    suite = build()
    failures = suite.run(binary)
    print(suite.summary(failures))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()

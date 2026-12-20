"""Runs the hybridcli driver, and reads the vectors in testdata/."""

import gzip
import json
import os
import re
import subprocess
import zipfile

TESTDATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "testdata")

# RFC 10024 §4, in bytes, ECDHE first: the shares, the shared secret, and what the client keeps.
POINT, SCALAR, Z = 97, 48, 48
EK, DK, CT, K = 1568, 3168, 1568, 32
CLIENT_SHARE, SERVER_SHARE, SHARED, PRIVATE = POINT + EK, POINT + CT, Z + K, SCALAR + DK

# P-384's group order n.
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

INVALID_SECRET = "invalid-ecdh-secret internal_error"
INVALID_SHARE = "invalid-ecdh-share illegal_parameter"
INVALID_EK = "invalid-encapsulation-key illegal_parameter"
INVALID_DK = "invalid-decapsulation-key internal_error"


def run(binary, lines):
    """Sends the lines, and returns the exit status and the lines printed."""
    proc = subprocess.run([binary], input="".join(line + "\n" for line in lines),
                          capture_output=True, text=True)
    return proc.returncode, proc.stdout.splitlines()


def answers(binary, lines):
    """Answers to well-formed requests: one line each, and exit status 0."""
    status, out = run(binary, lines)
    if status != 0:
        raise SystemExit(f"FAIL: the driver exited with status {status} on well-formed input")
    if len(out) != len(lines):
        raise SystemExit(f"FAIL: {len(lines)} requests but {len(out)} answers")
    return out


def load_json(name):
    with open(os.path.join(TESTDATA, name)) as f:
        return json.load(f)


def scalar(d):
    """A private key d as 48 octets, big-endian, in hex."""
    return d.to_bytes(SCALAR, "big").hex()


def acvp_mlkem1024():
    """NIST ACVP's ML-KEM-1024 tests: (function, test) pairs, keyGen's function being 'keyGen',
    with the hex in lower case: 25 keyGen and 25 encapsulation tests, and 10 each of
    decapsulation, decapsulationKeyCheck and encapsulationKeyCheck, half of each passing."""
    out = []
    for name in ("acvp/ML-KEM-keyGen-FIPS203-internalProjection.json",
                 "acvp/ML-KEM-encapDecap-FIPS203-internalProjection.json"):
        for group in load_json(name)["testGroups"]:
            if group["parameterSet"] == "ML-KEM-1024":
                out += [(group.get("function", "keyGen"), t) for t in group["tests"]]
    counts = {}
    for f, t in out:
        key = (f, t.get("testPassed"))
        counts[key] = counts.get(key, 0) + 1
    assert counts == {("keyGen", None): 25, ("encapsulation", None): 25,
                      ("decapsulation", True): 5, ("decapsulation", False): 5,
                      ("decapsulationKeyCheck", True): 5, ("decapsulationKeyCheck", False): 5,
                      ("encapsulationKeyCheck", True): 5, ("encapsulationKeyCheck", False): 5}, counts
    return [(f, {k: v.lower() if isinstance(v, str) else v for k, v in t.items()}) for f, t in out]


def cavp_p384():
    """NIST CAVP's ECC CDH primitive tests for P-384, in lower-case hex: each has the CAVS's
    public key QCAVS, the IUT's key pair (dIUT, QIUT), and their shared secret ZIUT. Points are
    given as 04 ‖ x ‖ y."""
    with zipfile.ZipFile(os.path.join(TESTDATA, "cavp/ecccdhtestvectors.zip")) as z:
        text = z.read("KAS_ECC_CDH_PrimitiveTest.txt").decode()
    section = text[text.index("[P-384]"):]
    section = section[:section.index("[P-521]")]
    tests = []
    for block in section.split("COUNT = ")[1:]:
        fields = dict(re.findall(r"(\w+) = ([0-9a-fA-F]+)", block))
        tests.append({
            "count": int(block.split()[0]),
            "qcavs": "04" + fields["QCAVSx"].lower() + fields["QCAVSy"].lower(),
            "d": fields["dIUT"].lower(),
            "qiut": "04" + fields["QIUTx"].lower() + fields["QIUTy"].lower(),
            "z": fields["ZIUT"].lower(),
        })
    assert len(tests) == 25 and all(len(t["d"]) == 96 and len(t["qcavs"]) == 194 for t in tests)
    return tests


def wycheproof_p384():
    """Wycheproof's ECDH tests on secp384r1 with raw points, those whose public key is 97
    octets: 787 of 790 (a key of another length cannot be in a share of this group), 771 valid
    and 16 invalid, all beginning with 04; the invalid ones are off the curve, 7 of them with a
    coordinate of p or more. Every private key is in [1, n − 1], and is given as 48 octets."""
    every = [t for group in load_json("wycheproof/ecdh_secp384r1_ecpoint_test.json")["testGroups"]
             for t in group["tests"]]
    tests = [t for t in every if len(t["public"]) == 2 * POINT]
    p = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
    invalid = [t for t in tests if t["result"] == "invalid"]
    assert len(every) == 790 and len(tests) == 787, (len(every), len(tests))
    assert sum(t["result"] == "valid" for t in tests) == 771 and len(invalid) == 16
    assert all(t["public"][:2] == "04" for t in tests)
    assert sum(int(t["public"][2:98], 16) >= p or int(t["public"][98:], 16) >= p for t in invalid) == 7
    assert all(0 < int(t["private"], 16) < N for t in tests)
    for t in tests:
        t["private48"] = scalar(int(t["private"], 16))
    return tests


def cctv_modulus1024():
    """C2SP CCTV's ML-KEM-1024 encapsulation keys that fail FIPS 203's modulus check."""
    with gzip.open(os.path.join(TESTDATA, "cctv/modulus-ML-KEM-1024.txt.gz"), "rt") as f:
        keys = [line.strip().lower() for line in f if line.strip()]
    assert len(keys) == 1040 and len(set(keys)) == 1038 and all(len(k) == 2 * EK for k in keys)
    return keys

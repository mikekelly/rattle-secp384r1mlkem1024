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
    with the hex in lower case."""
    out = []
    for name in ("acvp/ML-KEM-keyGen-FIPS203-internalProjection.json",
                 "acvp/ML-KEM-encapDecap-FIPS203-internalProjection.json"):
        for group in load_json(name)["testGroups"]:
            if group["parameterSet"] == "ML-KEM-1024":
                out += [(group.get("function", "keyGen"), t) for t in group["tests"]]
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
    octets (787 of 790: a key of another length cannot be in a share of this group). Private
    keys are given as 48 octets."""
    tests = [t for group in load_json("wycheproof/ecdh_secp384r1_ecpoint_test.json")["testGroups"]
             for t in group["tests"] if len(t["public"]) == 2 * POINT]
    for t in tests:
        t["private48"] = scalar(int(t["private"], 16))
    return tests


def cctv_modulus1024():
    """C2SP CCTV's ML-KEM-1024 encapsulation keys that fail FIPS 203's modulus check."""
    with gzip.open(os.path.join(TESTDATA, "cctv/modulus-ML-KEM-1024.txt.gz"), "rt") as f:
        return [line.strip().lower() for line in f if line.strip()]

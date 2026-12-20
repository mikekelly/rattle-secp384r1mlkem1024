"""Interoperability with OpenSSL's SecP384r1MLKEM1024 (3.5 or later), the code that its TLS uses.

    python3 -I tests/openssl.py bazel-bin/cli/hybridcli [ROUNDS] [SEED]

OpenSSL's command line lists SecP384r1MLKEM1024 as a KEM but cannot encode its keys, so this
drives libcrypto's EVP API through ctypes, in the way that OpenSSL's TLS code uses it: for a
peer's share, a key of the group from EVP_PKEY_paramgen and then
EVP_PKEY_set1_encoded_public_key; EVP_PKEY_get1_encoded_public_key for its own share; and
EVP_PKEY_encapsulate and EVP_PKEY_decapsulate. A failure to create or set up an EVP context
stops the test; only the operation itself may fail where a case expects it to. OpenSSL 3.5.5
gives no raw private key for this group, so no private state moves between the two. OpenSSL
draws its own randomness; the driver's comes from a generator seeded with SEED (P-384 secrets
uniform in [1, n − 1]).

Each of ROUNDS rounds (25 by default):
- OpenSSL as the client: it generates a key pair; the driver answers its share; OpenSSL
  decapsulates the driver's share to the same 80-byte secret. With one bit of the ciphertext
  flipped, OpenSSL's secret is 80 bytes, keeps the same ECDH half and has another ML-KEM half
  (implicit rejection). OpenSSL gives no seed for its key pair, so that value is not computed.
- OpenSSL as the server: the driver makes a client share from random seeds; OpenSSL
  encapsulates to it; the driver's `finish` gets OpenSSL's secret. OpenSSL's own ML-KEM-1024
  key pair from the same seed has the share's encapsulation key; with one bit of OpenSSL's
  ciphertext flipped, the driver's secret must be the same ECDH half followed by exactly the
  implicit-rejection secret that that OpenSSL key gives for the flipped ciphertext.
Then, once, the failures that OpenSSL can be asked about:
- C2SP CCTV's 1,040 test cases of ML-KEM-1024 encapsulation keys that fail the modulus check
  (1,038 distinct keys), with a valid P-384 point: the driver gives
  `invalid-encapsulation-key`, and OpenSSL refuses the share;
- Wycheproof's 16 P-384 points that fail validation (off the curve, 7 of them with a
  coordinate of p or more), each in place of a genuine point: in a client share with OpenSSL's
  first encapsulation key, the driver gives `invalid-ecdh-share` and OpenSSL refuses the share
  or fails to encapsulate; in a server share with the ciphertext encapsulated to the receiving
  key pair, the driver's `finish` (with its first client state) gives `invalid-ecdh-share`, and
  OpenSSL's decapsulation (with its first key pair) fails.
OpenSSL cannot be asked about a decapsulation key or a private scalar, since it takes no
private key for this group; tests/vectors.py covers those.
"""

import ctypes
import ctypes.util
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
from driver import CLIENT_SHARE, INVALID_EK, INVALID_SHARE, N, POINT, SERVER_SHARE, SHARED, Z  # noqa: E402

GROUP = b"SecP384r1MLKEM1024"
OSSL_PARAM_OCTET_STRING = 5


class OsslParam(ctypes.Structure):
    """OpenSSL's OSSL_PARAM, for passing ML-KEM's seed to its key generation."""
    _fields_ = [("key", ctypes.c_char_p), ("data_type", ctypes.c_uint), ("data", ctypes.c_void_p),
                ("data_size", ctypes.c_size_t), ("return_size", ctypes.c_size_t)]


class LibCrypto:
    def __init__(self):
        path = ctypes.util.find_library("crypto") or "libcrypto.so.3"
        c = self.c = ctypes.CDLL(path)
        vp, sz, cp = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p
        psz = ctypes.POINTER(sz)

        def sig(name, res, *args):
            fn = getattr(c, name)
            fn.restype, fn.argtypes = res, list(args)

        sig("OpenSSL_version_num", ctypes.c_ulong)
        sig("OpenSSL_version", cp, ctypes.c_int)
        sig("EVP_PKEY_CTX_new_from_name", vp, vp, cp, cp)
        sig("EVP_PKEY_CTX_new_from_pkey", vp, vp, vp, cp)
        sig("EVP_PKEY_CTX_free", None, vp)
        sig("EVP_PKEY_free", None, vp)
        sig("EVP_PKEY_keygen_init", ctypes.c_int, vp)
        sig("EVP_PKEY_paramgen_init", ctypes.c_int, vp)
        sig("EVP_PKEY_CTX_set_group_name", ctypes.c_int, vp, cp)
        sig("EVP_PKEY_generate", ctypes.c_int, vp, ctypes.POINTER(vp))
        sig("EVP_PKEY_paramgen", ctypes.c_int, vp, ctypes.POINTER(vp))
        sig("EVP_PKEY_get1_encoded_public_key", sz, vp, ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)))
        sig("EVP_PKEY_set1_encoded_public_key", ctypes.c_int, vp, cp, sz)
        sig("EVP_PKEY_encapsulate_init", ctypes.c_int, vp, vp)
        sig("EVP_PKEY_encapsulate", ctypes.c_int, vp, cp, psz, cp, psz)
        sig("EVP_PKEY_decapsulate_init", ctypes.c_int, vp, vp)
        sig("EVP_PKEY_decapsulate", ctypes.c_int, vp, cp, psz, cp, sz)
        sig("EVP_PKEY_CTX_set_params", ctypes.c_int, vp, ctypes.POINTER(OsslParam))
        sig("CRYPTO_free", None, vp, cp, ctypes.c_int)
        sig("ERR_clear_error", None)
        if c.OpenSSL_version_num() < 0x30500000:
            raise SystemExit(f"FAIL: needs OpenSSL 3.5 or later, found {c.OpenSSL_version(0).decode()}")
        self.version = c.OpenSSL_version(0).decode()

    def keygen(self):
        """A new key pair: the key and its share (encoded public key)."""
        c = self.c
        ctx = c.EVP_PKEY_CTX_new_from_name(None, GROUP, None)
        key = ctypes.c_void_p()
        ok = ctx and c.EVP_PKEY_keygen_init(ctx) == 1 and c.EVP_PKEY_generate(ctx, ctypes.byref(key)) == 1
        c.EVP_PKEY_CTX_free(ctx)
        if not ok:
            raise SystemExit("FAIL: OpenSSL's key generation failed")
        return key.value, self.share(key.value)

    def mlkem1024_from_seed(self, seed):
        """OpenSSL's own ML-KEM-1024 key pair from the 64-byte seed d ‖ z (FIPS 203's
        ML-KEM.KeyGen_internal), as its "seed" key-generation parameter gives it."""
        c = self.c
        buf = ctypes.create_string_buffer(seed, len(seed))
        params = (OsslParam * 2)()
        params[0] = OsslParam(b"seed", OSSL_PARAM_OCTET_STRING, ctypes.cast(buf, ctypes.c_void_p), len(seed),
                              ctypes.c_size_t(-1).value)
        ctx = c.EVP_PKEY_CTX_new_from_name(None, b"ML-KEM-1024", None)
        key = ctypes.c_void_p()
        ok = (ctx and c.EVP_PKEY_keygen_init(ctx) == 1 and c.EVP_PKEY_CTX_set_params(ctx, params) == 1
              and c.EVP_PKEY_generate(ctx, ctypes.byref(key)) == 1)
        c.EVP_PKEY_CTX_free(ctx)
        if not ok:
            raise SystemExit("FAIL: OpenSSL's ML-KEM-1024 key generation from a seed failed")
        return key.value

    def share(self, key):
        p = ctypes.POINTER(ctypes.c_ubyte)()
        n = self.c.EVP_PKEY_get1_encoded_public_key(key, ctypes.byref(p))
        out = bytes(p[:n])
        self.c.CRYPTO_free(p, None, 0)
        return out

    def peer(self, share):
        """The peer's key from its share, as OpenSSL's TLS makes it, or None if refused."""
        c = self.c
        ctx = c.EVP_PKEY_CTX_new_from_name(None, GROUP, None)
        key = ctypes.c_void_p()
        ok = (ctx and c.EVP_PKEY_paramgen_init(ctx) == 1 and c.EVP_PKEY_CTX_set_group_name(ctx, GROUP) == 1
              and c.EVP_PKEY_paramgen(ctx, ctypes.byref(key)) == 1)
        c.EVP_PKEY_CTX_free(ctx)
        if not ok:
            raise SystemExit("FAIL: OpenSSL's paramgen for the group failed")
        if c.EVP_PKEY_set1_encoded_public_key(key.value, share, len(share)) != 1:
            c.EVP_PKEY_free(key.value)
            c.ERR_clear_error()
            return None
        return key.value

    def encapsulate(self, key):
        """(server share, secret), or None if the encapsulation itself fails; a failure to set it up
        stops the test."""
        c = self.c
        ctx = c.EVP_PKEY_CTX_new_from_pkey(None, key, None)
        if not ctx or c.EVP_PKEY_encapsulate_init(ctx, None) != 1:
            raise SystemExit("FAIL: OpenSSL could not set up an encapsulation")
        ct_len, ss_len = ctypes.c_size_t(SERVER_SHARE), ctypes.c_size_t(SHARED)
        ct, ss = ctypes.create_string_buffer(SERVER_SHARE), ctypes.create_string_buffer(SHARED)
        ok = c.EVP_PKEY_encapsulate(ctx, ct, ctypes.byref(ct_len), ss, ctypes.byref(ss_len)) == 1
        c.EVP_PKEY_CTX_free(ctx)
        if not ok:
            c.ERR_clear_error()
            return None
        return ct.raw[:ct_len.value], ss.raw[:ss_len.value]

    def decapsulate(self, key, server_share, size=SHARED):
        """The secret, or None if the decapsulation itself fails; a failure to set it up stops
        the test."""
        c = self.c
        ctx = c.EVP_PKEY_CTX_new_from_pkey(None, key, None)
        if not ctx or c.EVP_PKEY_decapsulate_init(ctx, None) != 1:
            raise SystemExit("FAIL: OpenSSL could not set up a decapsulation")
        ss_len = ctypes.c_size_t(size)
        ss = ctypes.create_string_buffer(size)
        ok = c.EVP_PKEY_decapsulate(ctx, ss, ctypes.byref(ss_len), server_share, len(server_share)) == 1
        c.EVP_PKEY_CTX_free(ctx)
        if not ok:
            c.ERR_clear_error()
            return None
        return ss.raw[:ss_len.value]


def main():
    binary = sys.argv[1]
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 25
    rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    ssl = LibCrypto()
    failures = []
    checks = 0

    def expect(name, have, want):
        nonlocal checks
        checks += 1
        if have != want:
            failures.append((name, want, have))

    def flip(share):
        """The share with one bit of its ML-KEM ciphertext flipped."""
        out = bytearray(share)
        out[POINT + rng.randrange(driver.CT)] ^= 1 << rng.randrange(8)
        return bytes(out)

    # OpenSSL as the client.
    keys = [ssl.keygen() for _ in range(rounds)]
    for _, share in keys:
        if len(share) != CLIENT_SHARE:
            raise SystemExit(f"FAIL: OpenSSL's share has {len(share)} bytes")
    randomness = [(rng.randbytes(32), rng.randrange(1, N)) for _ in keys]
    answers = driver.answers(binary, [f"server {share.hex()} {m.hex()} {driver.scalar(y)}"
                                      for (_, share), (m, y) in zip(keys, randomness)])
    first_reply = None   # the driver's server share to OpenSSL's first key pair
    for i, ((key, _), answer) in enumerate(zip(keys, answers)):
        fields = answer.split()
        if len(fields) != 2 or len(fields[0]) != 2 * SERVER_SHARE:
            expect(f"round {i}: the driver answers OpenSSL's share", answer, "a server share and a secret")
            continue
        server_share, shared = (bytes.fromhex(f) for f in fields)
        if i == 0:
            first_reply = server_share
        expect(f"round {i}: OpenSSL decapsulates the driver's share", ssl.decapsulate(key, server_share), shared)
        # OpenSSL gives no seed for its key pair, so the implicit-rejection secret cannot be
        # computed here: this checks its length, that the ECDH half is kept and that the ML-KEM
        # half changes. The other direction, below, checks the exact value.
        rejected = ssl.decapsulate(key, flip(server_share))
        expect(f"round {i}: implicit rejection in OpenSSL changes the ML-KEM half only",
               (len(rejected), rejected[:Z], rejected[Z:] != shared[Z:]) if rejected else None,
               (SHARED, shared[:Z], True))

    # OpenSSL as the server.
    seeds = [(rng.randbytes(64), rng.randrange(1, N)) for _ in range(rounds)]
    ours = [a.split() for a in driver.answers(binary, [f"client {s.hex()} {driver.scalar(d)}" for s, d in seeds])]
    replies, requests = [], []
    for i, ((seed, _), fields) in enumerate(zip(seeds, ours)):
        if len(fields) != 2:
            expect(f"round {i}: the driver makes a client share", " ".join(fields), "a share and a private state")
            continue
        share_hex, private_hex = fields
        peer = ssl.peer(bytes.fromhex(share_hex))
        if peer is None:
            failures.append((f"round {i}: OpenSSL takes the driver's share", "a key", None))
            continue
        reply = ssl.encapsulate(peer)
        ssl.c.EVP_PKEY_free(peer)
        if reply is None:
            failures.append((f"round {i}: OpenSSL encapsulates to the driver's share", "a reply", None))
            continue
        # OpenSSL's own ML-KEM-1024 key pair from the same seed: its encapsulation key must be
        # the share's, and it gives the exact implicit-rejection secret of a flipped ciphertext.
        mlkem_key = ssl.mlkem1024_from_seed(seed)
        expect(f"round {i}: OpenSSL's ML-KEM-1024 key from the seed is the share's",
               ssl.share(mlkem_key).hex(), share_hex[2 * POINT:])
        flipped = flip(reply[0])
        rejection = ssl.decapsulate(mlkem_key, flipped[POINT:], driver.K)
        ssl.c.EVP_PKEY_free(mlkem_key)
        replies.append((i, share_hex, private_hex, reply, rejection))
        requests += [f"finish {private_hex} {reply[0].hex()}", f"finish {private_hex} {flipped.hex()}"]
    finished = driver.answers(binary, requests)
    for (i, _, _, (server_share, shared), rejection), (good, bad) in zip(replies, zip(finished[0::2], finished[1::2])):
        expect(f"round {i}: the driver's finish of OpenSSL's reply", good, shared.hex())
        expect(f"round {i}: implicit rejection: the driver's secret is the ECDH half and OpenSSL's "
               "ML-KEM-1024 rejection secret", bad, (shared[:Z] + rejection).hex() if rejection else None)

    # Failures that OpenSSL can be asked about.
    key0, good_share = keys[0]
    point, ek = good_share[:POINT], good_share[POINT:]
    m, y = randomness[0]
    bad_eks = driver.cctv_modulus1024()
    have = driver.answers(binary, [f"server {point.hex()}{e} {m.hex()} {driver.scalar(y)}" for e in bad_eks])
    for i, (e, answer) in enumerate(zip(bad_eks, have)):
        expect(f"CCTV modulus 1024 line {i + 1}: the driver", answer, INVALID_EK)
        peer = ssl.peer(point + bytes.fromhex(e))
        expect(f"CCTV modulus 1024 line {i + 1}: OpenSSL refuses the share", peer, None)
        if peer:
            ssl.c.EVP_PKEY_free(peer)

    # Each invalid point in place of a genuine one: in a client share with OpenSSL's first
    # encapsulation key; in a server share with the ciphertext that was encapsulated to that
    # same key pair (for OpenSSL's decapsulation with it) or to the driver's first client share
    # (for the driver's finish with its private state).
    bad_points = [t for t in driver.wycheproof_p384() if t["result"] == "invalid"]
    if not replies or first_reply is None:
        failures.append(("the checks below need the first round each way", "both", None))
    else:
        private_hex, driver_ct = replies[0][2], replies[0][3][0][POINT:]
        openssl_ct = first_reply[POINT:]
        requests = []
        for t in bad_points:
            requests += [f"server {t['public']}{ek.hex()} {m.hex()} {t['private48']}",
                         f"finish {private_hex} {t['public']}{driver_ct.hex()}"]
        have = driver.answers(binary, requests)
        for t, (server_answer, finish_answer) in zip(bad_points, zip(have[0::2], have[1::2])):
            name = f"Wycheproof P-384 {t['tcId']}"
            expect(f"{name} in a client share: the driver", server_answer, INVALID_SHARE)
            peer = ssl.peer(bytes.fromhex(t["public"]) + ek)
            expect(f"{name} in a client share: OpenSSL refuses it or fails to encapsulate",
                   ssl.encapsulate(peer) if peer else None, None)
            if peer:
                ssl.c.EVP_PKEY_free(peer)
            expect(f"{name} in a server share: the driver", finish_answer, INVALID_SHARE)
            expect(f"{name} in a server share: OpenSSL's decapsulation fails",
                   ssl.decapsulate(key0, bytes.fromhex(t["public"]) + openssl_ct), None)

    for key, _ in keys:
        ssl.c.EVP_PKEY_free(key)
    for name, want, have in failures[:10]:
        print(f"FAIL {name}\n  want {str(want)[:72]}\n  got  {str(have)[:72]}")
    print(f"{ssl.version}: {rounds} rounds each way, and {len(bad_eks)} + {2 * len(bad_points)} failures; "
          f"{checks - len(failures)} of {checks} checks agree")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()

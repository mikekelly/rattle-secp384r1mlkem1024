"""Every failure leaves every output byte zero, and every success writes every output byte.

    python3 -I tests/zeroing.py bazel-bin/cli/hybridcli

Sends each request of tests/vectors.py twice: as it is, and in its `-filled` form, for which
the driver fills the outputs with the byte ff before the call and prints the outcome and every
output after it, whatever the outcome. For each pair: the outcome is the same; on a failure,
every byte of every output is zero (`share` and `private` from `client_share`, `server_share`
and `shared` from `server_respond`, `shared` from `client_finish`); on success, the outputs are
exactly those of the plain request, whose buffers started at zero, so that no byte was left as
it was. The contracts state the same (docs/CLAIMS.md); this tests the executable.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
import vectors  # noqa: E402

# The outputs of each request, in bytes, in the order in which the driver prints them.
OUTPUTS = {"client": (driver.CLIENT_SHARE, driver.PRIVATE), "server": (driver.SERVER_SHARE, driver.SHARED),
           "finish": (driver.SHARED,)}


def main():
    binary = sys.argv[1]
    requests = [request for _, request, _, _, _ in vectors.build().cases]
    plain = driver.answers(binary, requests)
    filled = driver.answers(binary, [request.replace(" ", "-filled ", 1) for request in requests])
    counts = {}
    failures = []
    for request, have_plain, have_filled in zip(requests, plain, filled):
        word = request.split()[0]
        sizes = OUTPUTS[word]
        fields = have_filled.split()
        ok = len(fields) == 1 + len(sizes) and all(len(f) == 2 * n for f, n in zip(fields[1:], sizes))
        first = have_plain.split()[0]
        if first.startswith("invalid-"):
            outcome = first
            ok = ok and fields[0] == outcome and all(set(f) == {"0"} for f in fields[1:])
        else:
            outcome = "success"
            ok = ok and fields[0] == outcome and fields[1:] == have_plain.split()
        counts[(word, outcome)] = counts.get((word, outcome), 0) + 1
        if not ok:
            failures.append((request[:72], have_plain[:72], have_filled[:72]))
    for request, want, have in failures[:10]:
        print(f"FAIL {request}\n  plain  {want}\n  filled {have}")
    successes = sum(n for (_, outcome), n in counts.items() if outcome == "success")
    kinds = ", ".join(f"{word} {outcome} {n}" for (word, outcome), n in sorted(counts.items())
                      if outcome != "success")
    print(f"{len(requests)} requests with the outputs filled with ff first: {successes} successes wrote "
          f"every output byte as the plain request did, {len(requests) - successes} failures left every "
          f"output byte zero ({kinds}); {len(failures)} failures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()

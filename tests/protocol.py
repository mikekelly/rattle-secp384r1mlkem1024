"""The hybridcli driver's protocol: malformed requests stop it with exit status 2, after
answering every request before them, and nothing else does.

    python3 -I tests/protocol.py bazel-bin/cli/hybridcli

Each malformed line is sent between two well-formed ones. Among them: each field of each
request (and of its `-filled` form) one byte short and one byte long, empty, with an odd number of digits, or with a digit
that is not hex; a field missing or extra; two spaces, a leading or trailing space, a tab or a
carriage return; and unknown or misspelled requests. It also checks that empty lines are
skipped, that the last line needs no newline, and that hex digits may be upper case; and that
a line that is not UTF-8 is an input error, which stops the driver with exit status 1.
"""

import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402

SEED, SECRET, M = "11" * 64, "22" * 48, "33" * 32   # SECRET is a valid P-384 scalar


def malformed_lines(share, private, server_share):
    def variants(value):
        return ["", value[:-2], value + "00", value[:-1], value[:-1] + "g", "0x" + value[2:]]

    # (template, its fields) for each request; each field in turn gets each variant.
    requests = [("client", [SEED, SECRET]), ("server", [share, M, SECRET]),
                ("finish", [private, server_share]), ("client-filled", [SEED, SECRET]),
                ("server-filled", [share, M, SECRET]), ("finish-filled", [private, server_share])]
    lines = []
    for word, fields in requests:
        for i, value in enumerate(fields):
            for bad in variants(value):
                lines.append(" ".join([word] + fields[:i] + [bad] + fields[i + 1:]))
        lines += [" ".join([word] + fields[:-1]), " ".join([word] + fields + [fields[-1]]), word,
                  word + "  " + " ".join(fields), " " + word + " " + " ".join(fields),
                  word + " " + " ".join(fields) + " ", word + "\t" + " ".join(fields),
                  word + " " + " ".join(fields) + "\r", word.upper() + " " + " ".join(fields)]
    lines += [f"keygen {SEED} {SECRET}", f"respond {share} {M} {SECRET}", f"clients {SEED} {SECRET}",
              f"client-filed {SEED} {SECRET}", "x", " "]
    return lines


def main():
    binary = sys.argv[1]
    good = f"client {SEED} {SECRET}"
    share, private = driver.answers(binary, [good])[0].split()
    server_answer = driver.answers(binary, [f"server {share} {M} {SECRET}"])[0]
    server_share, shared = server_answer.split()
    answer = f"{share} {private}"
    failures = []
    bad = malformed_lines(share, private, server_share)
    for line in bad:
        status, out = driver.run(binary, [good, line, good])
        if status != 2 or out != [answer]:
            failures.append((repr(line[:80]), "exit 2 after one answer", f"exit {status}, {len(out)} answers"))
    # Well-formed edge cases.
    status, out = driver.run(binary, ["", good, "", "", f"finish {private.upper()} {server_share.upper()}"])
    if status != 0 or out != [answer, shared]:
        failures.append(("empty lines and upper-case hex", "exit 0, two answers", f"exit {status}, {out}"))
    proc = subprocess.run([binary], input=good, capture_output=True, text=True)
    if proc.returncode != 0 or proc.stdout != answer + "\n":
        failures.append(("no final newline", "exit 0 and one answer", f"exit {proc.returncode}"))
    status, out = driver.run(binary, [])
    if status != 0 or out != []:
        failures.append(("empty input", "exit 0", f"exit {status}, {out}"))
    proc = subprocess.run([binary], input=f"{good}\n".encode() + b"client \xff\n" + f"{good}\n".encode(),
                          capture_output=True)
    if proc.returncode != 1 or proc.stdout.decode().splitlines() != [answer]:
        failures.append(("a line that is not UTF-8", "exit 1 after one answer", f"exit {proc.returncode}"))
    for name, want, have in failures[:10]:
        print(f"FAIL {name}\n  want {want}\n  got  {have}")
    print(f"{len(bad)} malformed requests each stopped the driver with exit status 2; "
          f"3 well-formed edge cases and 1 input error; {len(failures)} failures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()

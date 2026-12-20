# CCTV's ML-KEM-1024 modulus vectors

`modulus-ML-KEM-1024.txt.gz` comes, unchanged, from C2SP's CCTV project,
https://github.com/C2SP/CCTV/tree/b88c4b206254/ML-KEM (commit b88c4b206254, file
`modulus/ML-KEM-1024.txt.gz`), where the vectors are dedicated to the public domain under
CC0 1.0. CCTV's README there describes them; this note is ours.

Each line is the hex of one ML-KEM-1024 encapsulation key that must fail FIPS 203's modulus
check (§7.2): one of its 12-bit values is q = 3329 or more. The file has 1,040 lines and 1,038
distinct keys (lines 1 and 17 are equal, and so are lines 10 and 784). `tests/vectors.py` and
`tests/openssl.py` use every line.

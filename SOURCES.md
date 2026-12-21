# Sources

The test vectors in `testdata/` are copied unchanged from the component repositories, which
fetched them on 20 December 2026, pinned to these commits. SHA-256 of each file follows, and
each matches the hash that the component repository records.

- `testdata/acvp/ML-KEM-keyGen-FIPS203-internalProjection.json` and
  `testdata/acvp/ML-KEM-encapDecap-FIPS203-internalProjection.json`: NIST ACVP-Server,
  https://github.com/usnistgov/ACVP-Server, commit c719d09ba78c,
  `gen-val/json-files/ML-KEM-keyGen-FIPS203/` and `ML-KEM-encapDecap-FIPS203/` (by way of
  rattle-mlkem's `testdata/acvp/`). From the National Institute of Standards and Technology;
  its notice is in `third_party/acvp/NOTICE.txt`.
- `testdata/cavp/ecccdhtestvectors.zip`: NIST CAVP,
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/ecccdhtestvectors.zip
  (`KAS_ECC_CDH_PrimitiveTest.txt`, the ECC CDH primitive tests; the tests use its P-384
  section), by way of rattle-p384's `testdata/cavp/`. From the National Institute of
  Standards and Technology; NIST's distribution statement for it is in
  `third_party/nist/NOTICE.txt`.
- `testdata/wycheproof/ecdh_secp384r1_ecpoint_test.json`: C2SP Wycheproof,
  https://github.com/C2SP/wycheproof, commit cb2308fa39a7, `testvectors_v1/` (by way of
  rattle-p384). Apache License 2.0: `third_party/wycheproof/LICENSE`.
- `testdata/cctv/modulus-ML-KEM-1024.txt.gz`: C2SP CCTV, https://github.com/C2SP/CCTV, commit
  b88c4b206254, `ML-KEM/modulus/ML-KEM-1024.txt.gz`, with `/` written as `-` (by way of
  rattle-mlkem). CC0 1.0. `testdata/cctv/PROVENANCE.md` is our note on it; CCTV's README is
  not copied.
- The standards, read and cited (with short quotations) in `README.md` and the files of `docs/`,
  and not in this repository: RFC 10024, RFC 9954 and RFC 9846, from
  https://www.rfc-editor.org/rfc/rfcNNNN.txt, and FIPS 203, from
  https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf, all fetched on 20 December 2026.
  The hashes below are of the texts that were read.

```
1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713  testdata/acvp/ML-KEM-keyGen-FIPS203-internalProjection.json
42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055  testdata/acvp/ML-KEM-encapDecap-FIPS203-internalProjection.json
5fff092551f2d72e89a3d9362711878708f9a14b502f0dfae819649105b0ea39  testdata/cavp/ecccdhtestvectors.zip
ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3  testdata/wycheproof/ecdh_secp384r1_ecpoint_test.json
5792e788280ecdf5be7bfd2d8b66e18a0f9b9c80f4beb1d801fd27d20e882bf7  testdata/cctv/modulus-ML-KEM-1024.txt.gz
5efcfacef53549ec4ff57450dfec28085b34cf3f34d829c541c0ddbe19230dfe  rfc10024.txt (read; not in this repository)
db5b9f76fa7182dd02e05e1e0640f095cb51ccc8dd035fca38d66f9189d55ad0  rfc9954.txt (read; not in this repository)
b1bee06a814f92ca4677c85b97519be53869b2bf8edc79ade955fb51c0402b17  rfc9846.txt (read; not in this repository)
fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac  nist.fips.203.pdf (read; not in this repository)
```

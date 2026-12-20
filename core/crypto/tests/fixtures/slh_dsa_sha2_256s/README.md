# SLH-DSA-SHA2-256s vectors

FIPS 205's test vectors for the one parameter set a phrase's kept key uses, as NIST's
ACVP server publishes them. `tests/slh_dsa_sha2_256s_vectors.rs` runs them against the
implementation, and the kept pair's tests in `src/provider/kept_pair.rs` run them through the
pair's own path.

Source: <https://github.com/usnistgov/ACVP-Server>, commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`, the `internalProjection.json` of each of
`gen-val/json-files/SLH-DSA-keyGen-FIPS205/`, `SLH-DSA-sigGen-FIPS205/` and
`SLH-DSA-sigVer-FIPS205/` (vsId 53, revision FIPS205). The projection carries each case's inputs
and its expected result in one file.

| File | Upstream file's SHA-256 | Groups kept (`tgId`) | Cases |
| --- | --- | --- | --- |
| `keygen.json` | `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592` | 9 | 10 |
| `siggen.json` | `88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347` | 23 (deterministic), 59 (hedged, randomness given) | 7 + 7 |
| `sigver.json` | `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0` | 23 | 14, 12 of them must fail |

Each file is the upstream file with only these groups left in `testGroups`, every field of the
groups and cases as published, re-indented. Kept: every SLH-DSA-SHA2-256s group whose
`signatureInterface` is `external` and `preHash` is `pure`, the form the kept key signs in, and the
keyGen group. Left out: every other parameter set; the `preHash` groups, a form the kept key does
not use; and the `internal` groups, which drive the signing algorithm below its context
encoding through a hook the implementation exposes only under a test feature this tree does not
enable. The pure groups give contexts of up to 255 bytes, the empty one among them.

To make them again, from the three upstream files:

```python
keep = {"keyGen": [9], "sigGen": [23, 59], "sigVer": [23]}
d["testGroups"] = [g for g in d["testGroups"] if g["tgId"] in keep[mode]]
json.dump(d, out, indent=1)
```

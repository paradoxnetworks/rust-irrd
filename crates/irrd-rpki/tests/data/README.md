# RPKI test fixture

Captured from the live RPKI with rpki-client 9.7 (`rpki-client -j -d <cache> -t /etc/tals/ripe.tal <out>`), reduced
with `../capture.sh`. `NOW` is the capture time (POSIX seconds); every oracle run uses `-P $(cat NOW)`.

`tals/ripe.tal` is the RIPE NCC TAL. `ripe-cache.tar.zst` (zstd -19, about 18 MB) is the reduced cache; tests
unpack it once per process with `common::fixture_cache()` (needs `tar` and `zstd`).

Why a tarball: rpki-client rejects a manifest if any listed file is missing, and RIPE's `DEFAULT` publication
point lists about 23,000 member certificates (36 MB loose), so all of it must be present.

Kept CAs (under `rpki.ripe.net/repository/DEFAULT/`): `2b/81fd1a-47a7-45d8-be74-3ac9e56c3089/1` (20 ASPAs),
`00/c6179a-160d-40e2-ae86-7d134980c5be/1` (ROAs only), `1c/493283-e6cd-41bb-b5bc-78f60522d035/1` (2 BGPsec
router certificates). At NOW rpki-client reports 399 ROAs / 21 ASPAs / 2 BGPsec keys.

## rpki-client 9.7 cache layout as observed

- `<cache>/ta/<name>/<file>.cer`: the trust anchor certificate fetched from the TAL (`ta/ripe/ripe-ncc-ta.cer`).
- `<cache>/<host>/<path-from-rsync-url>`: the validated tree, one directory per repository host, mirroring the
  rsync URL (`rpki.ripe.net/repository/ripe-ncc-ta.mft`, `.../DEFAULT/<xx>/<uuid>/1/*.roa|*.asa|*.cer|*.mft|*.crl`).
  RRDP and rsync both end up here.
- `<cache>/.rrdp/<SHA256 hex of notification URL>/.state`: RRDP session state, and `.rsync/<host>/...`: rsync
  working copies, `.ta/`: TA staging. None of these are needed with `-n`; the fixture omits them.
- ROAs are `*.roa`, ASPA `*.asa`, BGPsec router certificates are `*.cer` named `...-bgpsec-<asn>-<n>.cer`.
- With `-n` rpki-client only reads the valid tree; it still wants a writable cache directory.

## Oracle flags (verified with `rpki-client -h` and the man page)

`-n` offline, `-j` write `<outdir>/json` (keys `metadata`, `roas`, `bgpsec_keys`, `nonfunc_cas`, `aspas`),
`-P <posix-seconds>` validation time, `-d <cachedir>`, `-t <tal>` (repeatable), `-f <file>` parse one file.
As root rpki-client drops to the `_rpki-client` user, so cache, TAL and outdir must be readable/writable by it.

## Manifests must be complete (details)

rpki-client rejects a manifest if any listed file is missing ("bad message digest"). So ancestors keep every file
of their publication point, and only the named CA directories are kept below them. RIPE's intermediate CA
(`rpki.ripe.net/repository/DEFAULT/`) lists about 23,000 member certificates, about 36 MB.

## objects/ (unit-test fixtures, loaded with `include_bytes!`)

Copied from the fixture cache, unchanged:

- `ripe-ta.cer`: the RIPE NCC trust anchor (`ta/ripe/ripe-ncc-ta.cer`); its key is the one in `tals/ripe.tal`.
- `ripe-ca.cer`: the RIPE intermediate CA signed by the TA
  (`rpki.ripe.net/repository/ec334d0f3a18be0021b7b8e842287641acb1731a.cer`).
- `lir-ca.cer`: the LIR CA that issued the BGPsec router certificates
  (`rpki.ripe.net/repository/DEFAULT/ZElsSn06I8ONKqy0awbLYXVHsR8.cer`).
- `bgpsec-router.cer`: `.../DEFAULT/1c/493283-e6cd-41bb-b5bc-78f60522d035/1/ZElsSn06I8ONKqy0awbLYXVHsR8-YqenvL4mDiSsMGfyJn6OnjLOd5o-bgpsec-00003cca-00000001.cer`.
- `ee.cer`: the EE certificate of `.../DEFAULT/1c/493283-e6cd-41bb-b5bc-78f60522d035/1/B8yRPntqYPZUIAOWbomL0gXakqg.roa`
  (bytes 92..1373 of the ROA: the SignedData `certificates` entry).

Generated for tests only:

- `test-rsa2048.der`: an RSA-2048 private key (PKCS#1 DER, from `openssl genpkey -algorithm RSA`) that unit tests use to
  re-sign mutated certificates. It protects nothing.
- `synth-keys/k00.der` .. `k14.der`: fifteen more RSA-2048 private keys (PKCS#1 DER, `openssl genpkey -algorithm RSA
  -pkeyopt rsa_keygen_bits:2048 | openssl rsa -traditional -outform DER`) for the hand-built repositories of
  `tests/validate.rs` (`tests/common/synth.rs`). A key's SKI is its SHA-1, so a chain of distinct CAs needs distinct
  keys: k00 is the synthetic TA, k01..k12 are CAs, k14 signs every EE certificate. They protect nothing.

CRLs (copied unchanged from the fixture cache, used by `src/crl/tests.rs`):

- `ripe-ta.crl`: the trust anchor's CRL (`rpki.ripe.net/repository/ripe-ncc-ta.crl`, issuer `ripe-ta.cer`), 8 revoked
  entries, CRL number 92.
- `lir-ca.crl`: the CRL of `lir-ca.cer` (`.../DEFAULT/1c/493283-e6cd-41bb-b5bc-78f60522d035/1/ZElsSn06I8ONKqy0awbLYXVHsR8.crl`),
  2 revoked entries with 18-octet serials, CRL number 107.

Signed objects (copied unchanged from the fixture cache, all issued by `lir-ca.cer`; used by `src/cms/tests.rs` and
the signed-object parsers):

- `lir-ca.roa`: `.../DEFAULT/1c/493283-e6cd-41bb-b5bc-78f60522d035/1/B8yRPntqYPZUIAOWbomL0gXakqg.roa` (the ROA whose
  EE certificate is `ee.cer`).
- `lir-ca.mft`: `.../DEFAULT/1c/493283-e6cd-41bb-b5bc-78f60522d035/1/ZElsSn06I8ONKqy0awbLYXVHsR8.mft`.
- `lir-ca.asa`: `.../DEFAULT/1c/493283-e6cd-41bb-b5bc-78f60522d035/1/jLdlTOvaTnLzdI384tzQjMmvuCQ.asa`.

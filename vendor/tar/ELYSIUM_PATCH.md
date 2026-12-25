# Elysium tar 0.4.46 patch

Pinned registry library source and text metadata, MIT OR Apache-2.0; see both included licenses.
UPSTREAM.json records the original crate checksum, revision and file digests.
Only src/archive.rs and src/lib.rs have code changes.

Adds Archive::set_allow_sparse(bool), default true, and the typed I/O error
SparseEntriesDisabled. Opting out rejects GNU sparse metadata in normal
iteration after the original non-sparse branch, before building sparse block
vectors or reading extension blocks. Raw iteration retains its original view
and does not expand sparse metadata. Regular GNU/PAX processing is unchanged.

Elysium script inventory opts out: sparse files were already unsupported.
Early refusal may change the error precedence for malformed sparse metadata;
supported archive behavior and all input size limits are retained. No second
parser, second decompression pass or unbounded compressed-source copy is added.

Focused API coverage lives in Infrastructure/Tests/Test-TarSparseOption.rs.
Upstream fixture archives are not vendored. The async upstream development test dependencies are not part of Elysium's
dependency graph; this patch does not claim that entire upstream suite passed.

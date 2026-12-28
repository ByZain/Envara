# Native application registry source

**Status:** This registry belongs to the optional `pf-utun` native helper
(`envara-pf-native`), not the current default `transparent-pf` route.
Production signature, privileges and live PF behavior require separate
acceptance.

`app-registry.c` implements registration, immutable snapshot copying, current
version resolution and storage retirement for the native PF helper. Its
inspection results always have `ready=false` and `protected_ready=false`.

Production uses only `/Library/PrivilegedHelperTools/io.envara.pf-apps`, separate
from the installed routing component. It requires real/effective root and
canonical, root-owned, nonwritable, ACL-free ancestors. Opening with `create=0`
and resolving records perform no writes. Fixture mode requires a nonroot caller
and a canonical, self-owned `0700` temporary parent; its records cannot be used
in production.

An immutable descriptor pins the original canonical bundle, bundle identifier
and designated signature requirement. Before copying, registration appends and
flushes a version intent. A validated interrupted intent blocks fallback to an
older snapshot and can be followed by a fresh copy. An unverified journal
refuses further registration. Committing
requires a complete copied-tree manifest, strict original and copied nested
signature validation, equal code identity/content/executable hashes, unchanged
original identity, exact directory inventories and current named-file identity.
The commit and directories are flushed before acknowledgement. A lost reply may
be recovered by read-only resolution of that exact committed version.

Copies preserve original file bytes, relative names, executable bits and bounded
relative internal framework symlink text. They seal directories to `0555` and
regular files to `0444` plus original execution bits. External, absolute,
dangling or cyclic links; regular-file hardlinks; setid bits; extended ACLs;
special nodes; and unknown extended attributes refuse. macOS-generated
`com.apple.provenance` and `com.apple.macl` (the system's TCC access list, which
it attaches to a bundle launched directly) of at most 256 bytes each are
permitted outside the content manifest, are not copied, and are never removed or
rewritten. Other metadata-dependent bundles
need an explicitly reviewed preservation policy; refusal is intentional.

Updates require the exact previous current version and the pinned original
path/identifier/designated requirement. An original update invalidates existing
resolution. Only the latest committed snapshot resolves once its copy intent
has completed. It is the sole retained generation after reclamation. Capacity
remains bounded to 32 app IDs, 8 versions per app and 20,000 entries/2 GiB per
snapshot.

`app-reclaim-generations` binds to the authenticated controller's sealed lease
after confirmed native stop. The registry holds an exclusive lock against copy
and managed launch, checks the old executable paths for live processes, and
writes and syncs a retirement journal before deleting. Descriptor-relative
operations remove only verified snapshot payloads and their generation records.
A later confirmed stop can complete an interrupted retirement. The checkpoint
preserves the latest commit's predecessor and reports cumulative reclaimed
allocation in the storage inventory. Tickets, scoped data and installation
trust records are outside this operation.

The standalone fixture suite compiles with warnings as errors and uses
temporary self-owned bundles. It exercises process inventory with a disposable
inert fixture executable. Production signature, privileges and live PF behavior
require separate acceptance.

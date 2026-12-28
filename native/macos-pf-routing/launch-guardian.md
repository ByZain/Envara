# Native launch guardian slice

**Status:** This library belongs to the optional `pf-utun` native helper, not the
current default `transparent-pf` route. The current source is compiled into
`envara-pf-native` (`native/macos-pf-routing/Makefile` and
`scripts/build-macos-pf-routing.mjs`) and called by `app-supervisor.c` with
authority supplied by `app-native-factory.m`; the earlier frozen-832 snapshot
did not include it. Production readiness and whole-guard crash acceptance
remain false.

`launch-guardian.c` is a linkable blocking C library for the **actual parent** of
a staged application. It is independent of the Node controller. It creates no
groups, PF rules, route, DNS settings or tunnel. It does not resume a child on
its own: it sends `SIGCONT` only to the verified stopped direct child after an
explicit `B` resume byte passes fresh persistent-deny, resume-authority and
stopped-child identity checks. All reports keep `ready`, `protected_ready` and
`whole_guard_crash_verified` false.

The loop registers birth-bound `kqueue` watches for the controller, managed core
and owned front. Dependency exit or exec, identity change, nonrenewable monotonic
lease expiry, lease EOF, malformed input, and TERM/INT/HUP revoke the launch. The
supervisor sends SIGKILL only to its original, still unreaped direct child after
checking PID/birth/parent. It sends no group signal and does not assume external
helpers have stopped. Credential changes can trigger revocation without granting
authority to signal an unrelated PID.

The loop duplicates the held tunnel socket with CLOEXEC and holds that duplicate
across revocation. Production validation requires root, console UID, three realm
GIDs, and an actual held utun control socket matching its reported name/control
identity. Fixture custody uses only an own AF_UNIX socket. The original FD stays
the caller's responsibility. Anonymous lease/recovery read pipes are distinct,
read-only, CLOEXEC, and validated by held descriptor identity. Release byte `R`
is a request, not authority: the child must have been reaped and **both compiled
native callbacks** must freshly verify persistent denial and scope quiescence.
Missing checks refuse arming. Failed or absent recovery leaves FD custody held.
Observers/checkers must be bounded and run only in the isolated native process.

The current fixed parent path is `app-supervisor.c`, which calls
`envara_launch_guard_run` **in the same process that forked the GUI child**. The
native factory supplies the sealed registration/lease, the original utun FD or
verified duplicate, the watched controller/core/front identities, and the live
persistent-deny and scope-quiescence callbacks. Production readiness, a fixed
GUI entry through `main.c` dispatch (which still passes a `NULL` provider),
whole-guard crash protection and actual native application/DNS/routing
acceptance remain open. The existing `launch-fixture` and `tunnel-core` entries
are not patched.

`envara_launch_guard_isolate_descriptors` is a child-side boundary for that
isolated entry: close descriptors >=3 except the explicit held set and mark the
held set CLOEXEC before creating the application. Actual descriptor-table
enumeration and a second inspection also close inherited descriptors above a
subsequently lowered RLIMIT_NOFILE. Do not invoke it in the GUI or
any multithreaded process. The normal application exec also needs the existing
POSIX_SPAWN_CLOEXEC_DEFAULT boundary.

Tests compile the native library with Clang `-Wall -Wextra -Werror` in an own
temporary directory and run real non-root scenarios (plus separate custody and
typed-retry fixtures). They cover abrupt controller SIGKILL, dependency death
and live same-birth exec, lease expiry despite KEEP, signal/EOF/malformed
revocation, FD closure/custody, premature release, actual descendant-held scope,
denial-check failure, wrong birth/parent, duplicate peer, missing authority,
unprivileged production, aliased pipes and wrong custody type. FD tests include
a descriptor above the lowered soft limit. The denial callback is explicitly a
fixture stub: no kernel policy exists.
Fixture scope proof is an anonymous pipe whose writer is held by every test child,
not a substitute for production process inventory. The own child exits on parent
death only to prevent orphan fixtures; arbitrary apps do not have that behavior.

SIGKILL of this guardian cannot be caught and releases its duplicate. This slice
does **not** prove whole-guardian crash protection or safe utun-name reuse. Actual
persistent denial, PF states, IPv6/raw traffic, DNS delegation, external helpers,
unaffected applications and real Notion routing remain acceptance gates. No
production protected launch may be opened from these tests.

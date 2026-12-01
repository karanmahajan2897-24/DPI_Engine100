# Changelog

All notable changes to this project are documented here. Versioning follows
[Semantic Versioning](https://semver.org/): MAJOR.MINOR.PATCH.

## [1.1.0] — Hardening pass

Prompted by a direct architectural review that flagged several correctness
and process gaps. This release addresses the ones that were feasible to fix
properly; it does **not** claim to have closed every gap (see "Still not
addressed" below and the README's "Known Limitations" section).

### Fixed
- **Bidirectional flow tracking.** Flows are now keyed by a *canonical*
  (direction-independent) five-tuple. Previously, a packet and its reply
  were tracked as two separate flows, so a block rule matched on one
  direction never affected the other — meaning blocking, e.g., an IP could
  silently only stop outbound traffic while letting the reply through.
  Fixed identically in `dpi_engine.py`, `dpi_engine.cpp`, and `website/core.js`.
- **`netflix.com` misclassified as Twitter.** `x.com` was matched as a
  substring, and `netflix.com` contains `x.com`. Fixed by requiring an exact
  domain/subdomain match for that specific pattern.
- **TLS Client Hello / SNI extraction assumed one packet = one handshake.**
  Real Client Hellos (long cipher suite lists, ALPN, key share extensions,
  etc.) routinely span multiple TCP segments. `dpi_engine.py` and
  `dpi_engine.cpp` now reassemble the handshake across segments, bounded to
  16KB, with a tri-state parse result (ok / need-more-data / definitely-not-
  a-handshake) so the buffer doesn't grow forever on non-TLS traffic. This
  is **not** implemented in the browser demo (`website/core.js`) — documented
  as a deliberate scope cut there, not a silent gap.
- **`--version` (C++) only worked as the first argument.** Fixed to scan all
  arguments.

### Added
- IP/TCP/UDP checksum verification, reported as a **diagnostic counter**
  rather than used to drop packets — see the code comment on
  `verify_l4_checksum` / `verifyL4Checksum` for why: checksum offload on the
  sending host routinely makes locally-captured packets show "invalid"
  checksums that are actually fine on the wire.
- 802.1Q / QinQ VLAN tag unwrapping (up to 2 levels).
- Per-packet exception hardening: a single malformed packet can no longer
  crash a whole run. Behavior is configurable via `--fail-open` (default —
  forward on parse error) / `--fail-closed` (drop on parse error).
- **Real multi-threading in the C++ build** (`--threads N`): packets are
  sharded across worker threads by a hash of their canonical five-tuple, so
  every packet of a given flow is guaranteed to land on the same thread —
  no locks needed, no cross-thread flow-state races. Verified to produce
  byte-identical output regardless of thread count (tested 1–16 threads).
  Python remains intentionally single-threaded (the GIL means extra threads
  wouldn't parallelize this CPU-bound work anyway); `--threads` on the
  Python CLI prints a note and is a no-op.
- Automated test suites for all three builds (`tests/test_python.py` via
  pytest, `tests/test_cpp.cpp`, `tests/test_js.js`), covering the fixes
  above plus a fuzz smoke test (random-byte "packets" must never crash the
  engine).
- `.github/workflows/ci.yml` running all three suites on push/PR.
- `pyproject.toml` — `dpi-engine` is now pip-installable with a console
  script entry point. Verified locally with `pip install -e .`.
- `--rules-file`, `--report-file`, `--json-report`, `--quiet` (previously
  added in the 1.0.x line, retained here).

### Still not addressed (see README "Known Limitations")
- No IPv6.
- Reassembly assumes TCP segments arrive in order; there's no real
  sequence-number-based reordering or retransmission handling.
- The whole capture is read into memory before processing (needed to shard
  work across threads) — no streaming/low-memory mode for very large
  captures.
- No coverage-guided fuzzing (AFL/libFuzzer) — the fuzz test here is a
  basic random-bytes smoke test, not adversarial/structure-aware fuzzing.
- Three independent implementations (Python/C++/JS) still means logic
  changes must be applied in up to three places by hand. The JS core is now
  at least genuinely shared between the website and its own test suite,
  which removes one axis of drift, but Python↔C++↔JS parity across future
  changes is still a manual discipline, not something the build system
  enforces.
- No performance benchmarking against line-rate traffic or comparison
  against established tools (nDPI, Suricata, Zeek).
- CI workflow has been verified logically and each command tested locally,
  but not yet run on actual GitHub Actions infrastructure.

## [1.0.0] — Initial simple/single-threaded engine

- PCAP read/write, Ethernet/IPv4/TCP/UDP parsing.
- TLS SNI extraction (single-packet only) and HTTP Host header extraction.
- Substring-based AppType classification.
- IP / App / domain blocking rules.
- Python and C++ builds, plus a browser-based interactive demo.
- Basic CLI I/O options (`--rules-file`, `--report-file`, `--json-report`,
  `--quiet`).

---
description: Verify artifacts after replacing a registry or package mirror, with fallback, concurrency protection, and seven-day audit reporting.
keywords: registry, mirror, supply chain, integrity, checksum, fallback, audit
title: Verified mirror pulls
---

## Why pinned verification is needed

Replacing a mirror changes only the source URL. It must not change the trusted
identity of an artifact. A mirror that is compromised, misconfigured, or routed
to the wrong content can otherwise serve different bytes under the same path.

`registry/mirrorguard` separates the mirror source list from the integrity
policy. The lockfile pins each artifact's SHA-256 digest and size. The same
lockfile works when the primary mirror URL is replaced, and failed sources are
skipped in configured order.

## Lockfile format

Store the lockfile in version control alongside the build inputs it protects:

```json
{
  "version": 1,
  "mirrors": [
    { "id": "replaced-mirror", "base_url": "https://mirror.example" },
    { "id": "trusted-baseline", "base_url": "https://trusted-baseline.example" }
  ],
  "artifacts": [
    {
      "key": "distribution-release",
      "path": "artifacts/registry_3.1.4_linux_amd64.tar.gz",
      "digest": "sha256:<sha256sum-output>",
      "size": 12345678
    }
  ]
}
```

Generate `digest` and `size` from the trusted baseline artifact:

```bash
sha256sum registry_3.1.4_linux_amd64.tar.gz
stat -c %s registry_3.1.4_linux_amd64.tar.gz
```

Artifact paths are relative to a mirror base. The policy validator rejects
parent traversal, query strings, fragments, embedded credentials, and
non-SHA-256 digests before a pull starts.

## Validate and fetch

Validate the policy without network access:

```bash
go run -mod=vendor ./cmd/mirrorguard verify-lock --lockfile mirror-lock.json
```

Fetch one artifact through the ordered mirrors and append a JSON Lines audit
record:

```bash
go run -mod=vendor ./cmd/mirrorguard fetch \
  --lockfile mirror-lock.json \
  --key distribution-release \
  --cache-dir /var/cache/mirrorguard \
  --audit-log /var/log/mirrorguard/audit.jsonl
```

Fetch every pinned artifact:

```bash
go run -mod=vendor ./cmd/mirrorguard fetch \
  --lockfile mirror-lock.json \
  --all \
  --cache-dir /var/cache/mirrorguard \
  --audit-log /var/log/mirrorguard/audit.jsonl
```

Each download is streamed to a temporary file while SHA-256 and byte count are
checked. A mismatch removes the temporary file, records an
`integrity_rejected` event with expected and actual digests, and tries the
next mirror. A verified object is renamed atomically into
`objects/sha256/<digest>`. If every mirror fails, the command exits non-zero
and no unverified object is published.

## Concurrency and cache behavior

Calls for the same artifact key share a striped in-process lock. After the
first verified publication, concurrent callers re-check the content-addressed
cache entry and receive the same path. Distinct keys use separate cache
objects and can proceed in parallel. The race-enabled tests launch 100
concurrent callers for one key and 100 distinct keys; the same-key case issues
exactly one network fetch.

Corrupt cache entries are removed and refetched. A valid cache entry is still
rehashed before use, so cache corruption cannot be served silently.

## Root-cause audit and seven-day gate

The audit log records policy decisions, mirror attempts, fallback transitions,
expected and actual digests, sizes, durations, and classified reasons such as
`checksum_mismatch`, `size_mismatch`, `http_status_500`, and `network_error`.
Use it to reconstruct which replaced source first served bad content and which
trusted source recovered the pull.

Build the rolling seven-day report:

```bash
go run -mod=vendor ./cmd/mirrorguard weekly \
  --audit-log /var/log/mirrorguard/audit.jsonl \
  --window 168h
```

The report counts blocked injection attempts, accepted injections, verified
pulls, cache hits, fallbacks, failures, and root causes by UTC day. It exits
non-zero when an accepted digest mismatch is present. Blocked malicious
responses do not make the verdict unclean because they never reach the cache
or build.

Run the command from a daily cron job or sidecar and retain the JSONL logs for
at least the investigation retention period. The
[`mirror-guard` workflow](https://github.com/distribution/distribution/blob/main/.github/workflows/mirror-guard.yml)
runs the race, fallback, concurrency, and overhead tests on pull requests and
a daily schedule.

## Performance budget

`TestPullOverheadWithinBudget` compares a baseline pull-and-publish path with
the verified path under a rate-limited 32 MiB/s transfer model. The asserted
budget is `verified / baseline <= 1.2`; the local CI-style run reports a
ratio near `1.02`. Run the focused checks with:

```bash
make test-mirror-guard
```

The component is stdlib-only apart from the already-vendored
`github.com/opencontainers/go-digest` package, so it does not require new
module dependencies.

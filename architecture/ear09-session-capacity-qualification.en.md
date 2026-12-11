# EAR-09 candidate session capacity qualification

Status: bounded test evidence for the proposed V121 session counts. It does not approve any permanent Relay owner policy or the Home, Standard or Extended capacity presets.

`TestRelayCandidateActiveSessionCapacity` uses the real Go Relay session runtime, synthetic Ed25519 device keys, distinct profile/device/binding/grant identifiers, and current authority rows in SQLite. For each candidate count (25, 100, 500), it fills the pending challenge slots and confirms the next challenge is denied. It then activates that many signed sessions, confirms the next signed activation is denied, resolves every active credential against the exact current SQLite authority, and checks that stopping the runtime removes all credentials and pending challenges. The test records the wall time to fill active sessions and the median, p95 and p99 of individual begin-and-finish operations. Its timing values are diagnostics, not acceptance thresholds.

The candidate counts come from V121. `MaxPending` was set equal to each count solely to exercise its boundary; this test does not choose a production `MaxPending`. Each simulated session uses its own binding value, but there are no open TCP/TLS sockets, HTTP requests, JetStream traffic, attachments, device fanout, Community voice or screen sharing. Therefore the result cannot establish an operator connection limit, process RSS limit, host load, production throughput or support for any complete V121 preset. The existing separate 128 MiB broker-only test is likewise not a full Home preset qualification.

On 11 December 2026, the network-disabled Linux/amd64 container `golang:1.27.4-alpine` (local image ID `sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280`) passed the targeted test with exit code 0. Reproduce from the repository root with an already populated `pawtalk-go-mod` Docker volume:

```powershell
docker run --rm --network none -v "${PWD}:/src" -v pawtalk-go-mod:/go/pkg/mod -v pawtalk-ear09-go-cache:/root/.cache/go-build -w /src/apps/server golang:1.27.4-alpine sh -c 'GOPROXY=off go test . -run "^TestRelayCandidateActiveSessionCapacity$" -count=1 -v -timeout=120s'
```

| Candidate | Active sessions | Fill wall time | Begin/finish p95 | Result |
| --- | ---: | ---: | ---: | --- |
| Home | 25 | 4.997 ms | 0.204 ms | Exact capacity and overflow passed |
| Standard | 100 | 16.050 ms | 0.261 ms | Exact capacity and overflow passed |
| Extended | 500 | 97.714 ms | 0.403 ms | Exact capacity and overflow passed |

The retained full targeted stdout has SHA-256 `D013BEFB0666E7AF560FAF66EC009C94A5BC8C53684913F06506994F5F2342CD`. A scoped session regression and `go vet .` also passed. A broad `go test ./... -count=1 -timeout=300s` run **did not pass**: the server package reached its five-minute package timeout during the pre-existing temporary sibling HTTPS test, while `internal/access` and `internal/relaypolicy` passed. This timeout has not been attributed to the new test. Container evidence is not Windows-native, installed-Server, power-loss or external-network evidence.

Before a production owner can select these numbers, measure actual connections and simultaneous HTTP requests; active and retained queue/attachment budgets; per-file, sender and physical disk ceilings; CPU/RSS and latency under message/attachment fanout; recovery after process kill and power loss; and Community continuity. The owner must decide missing values and approve the pinned NATS dependencies and final artifacts. Stock permanent Relay activation remains closed.

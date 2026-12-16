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

## Bounded pinned HTTPS and persistent broker follow-up

An opt-in Linux test now holds 25, 100 and 500 **real local TCP/TLS 1.3 connections** open. Every peer pins the generated certificate, completes the signed Relay session challenge and receives a credential under the existing synthetic Host observation and SQLite route/grant authority. The first 25 connections submit four 32 KiB opaque packets over authenticated HTTPS to the file-backed embedded JetStream. A fifth unique packet is denied at the exact pinned four-record queue boundary. With 500 authenticated connections still open, the recipient fetches and verifies one original packet. The broker has no network listener. The test stops if measured process heap exceeds 256 MiB or peak RSS exceeds 512 MiB; the Docker container additionally has a 768 MiB memory limit and two CPUs.

Run only when local resources are available, from the repository root with the pre-populated pinned Go module volume:

```powershell
docker run --rm --network none --memory 768m --cpus 2 -e PAWTALK_RELAY_EAR09_HTTPS_LOAD=1 -v "${PWD}:/src" -v pawtalk-go-mod:/go/pkg/mod -v pawtalk-ear09-go-cache:/root/.cache/go-build -w /src/apps/server golang:1.27.4-alpine sh -c 'GOPROXY=off go test . -run "^TestRelayCandidatePinnedHTTPSAndBrokerLoad$" -count=1 -v -timeout=120s'
```

The 11 December 2026 run passed with exit code 0; retained stdout SHA-256 `E4A985E8B90F6FC881ACB86CE4078B64C96078528F1F255358A6E568ADE55957`:

| Open authenticated TLS connections | Elapsed from start | Process CPU from start | TLS handshake + signed auth p95 | Heap allocated | Peak process RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 25 | 0.408 s | 0.436 s | 29.211 ms | 2.41 MB | 38.8 MiB |
| 100 | 1.904 s | 1.635 s | 25.851 ms | 4.70 MB | 43.6 MiB |
| 500 | 5.279 s | 5.407 s | 19.286 ms | 29.64 MB | 71.1 MiB |

The four accepted submissions took 142.821, 95.263, 110.801 and 139.970 ms; the denied fifth took 6.157 ms. Fetching 32 KiB with 500 connections open took 18.307 ms. These are one local container run, not stable capacity guarantees. The elapsed/CPU values after 25 connections include the four submissions; the 500 peers reuse one authenticated sender device and one recipient, so this is not 500 independent profiles or ten-device fanout. The test has no actual Manager service, Community/LiveKit router, attachments, simultaneous 500-request burst, 128 MiB queue, process kill or power-loss recovery. It does not qualify whole V121 presets, Windows-native behavior or Community continuity.

## Integrated Home candidate follow-up

On 16 December 2026, the opt-in `TestProtectedRelayHomeCandidateIntegratedLoad` passed in a network-disabled Linux/amd64 container with Go 1.27.3, two CPUs and a 3 GiB memory limit. The local image ID was `sha256:3eea84e3ecc3771ff0f901022594713dac818b82ea4857ff1f0fa12ebecd79d6`. Set `PAWTALK_RELAY_HOME_QUALIFICATION=1`, `PAWTALK_RELAY_HOME_FULL_QUEUE=1` and `PAWTALK_RELAY_HOME_FULL_ATTACHMENTS=1` to exercise the combined mode. It is not part of the default test run.

The combined mode held 25 pinned, authenticated TLS connections belonging to 25 distinct profiles, filled the file-backed embedded queue with 512 records of 256 KiB (128 MiB logical), rejected the next record, and wrote sixteen 128 MiB attachment objects through the HTTPS chunk API (2 GiB physical). The next attachment reservation was rejected. SQLite charged exactly 2 GiB for attachments and 128 MiB for the queue. After the broker reopened, all 512 queue records remained; its physical stream size was 134,372,864 bytes. Community state and voice routing through a synthetic media upstream answered before, during and after the Relay load. The combined run passed in 177.16 seconds, with a peak process RSS of 155,216 KiB. The fast 25-profile mode passed under Go's race detector. An earlier two-profile full queue run under the race detector also preserved all 512 records; the 25-profile combined workload has not been run under the race detector.

The test inserts 50 current SQLite grant profiles, but only 25 connect. It does not test 50 independently active users, actual LiveKit media or screen sharing, elapsed 14-day retention, power loss, installed Windows, or an external network. The 128 MiB per-file value and 16 retained attachment slots are test parameters, not an approved production policy. Permanent Relay activation remains closed until the complete owner, Host, artifact and recovery gates pass.

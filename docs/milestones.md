# Foundry delivery gates

Do not treat a documentation-only plan or synthetic fixture as a deployed integrated product.

## M0 — local installation and acceptance

- [x] Select product name **Foundry** and narrow repository ownership.
- [x] Supply one canonical Compose for the existing SR service, default `Dockerfile.mi` build, explicit local-container HTTP and direct worker port 8790 published on host `127.0.0.1`; no default proxy or invented MI/Kernel/Console daemons.
- [x] Document current functionality, external dependencies and trust boundaries.
- [x] Create `Creatidy/foundry` on canonical Forgejo and publish the bootstrap.
- [x] Integrate the reviewed local Compose and SR–MI acceptance changes (#25 and #22; [issue #1 receipt](https://forgejo.creatidy.com/Creatidy/foundry/issues/1#issuecomment-22585)).
- [x] Add native foreground launcher (PR #19) and interpreter-free `make start` discovery with exact-source compatibility checks and explicit SR checkout installation guidance. These increments are not a complete installer; owner-confirmed ROG browser/onboarding/restart evidence does not close inference, fresh-install, isolation, update or recovery acceptance.
- [x] Implement `make up` through `scripts/local_tls_up.py --local-http`, with automatic default build/image-ID resolution and no required `.env`, certificates or manually supplied image hash. The current source pins are SR `4925274ece1842e20125e258b8591c2107239f61` and its MI dependency `d65891668b7e79f7b666c021f02a1b4bf8c4ca9c`; dependency installation is not publication activation. Historical host evidence applies only to the revisions actually tested.
- [x] Retain protected Linux `local-tls-up` and add explicit `make tls-up` through the script's `--tls` mode, using generated overrides only. Advanced paths require `make build` first, exact TLS settings/project and no silent HTTP fallback.
- [x] Provide explicit native `make install`, loopback worker startup, and owner-operated `make bootstrap`; retain private SR claim issuance in Docker and optional MI cut/digest with optional image-ID assertion.
- [ ] **Local target acceptance:** on each supported native Linux, Windows WSL2/Ubuntu and Docker option, receive install/start, local UI, manual first-admin onboarding and authenticated functionality, including execution with an authorized resource, without mandatory certificates, image hashes or network setup. Implemented startup is not a completed clean-machine installer or target-host receipt.
- [ ] Verify first-run/restart, persistent identity/configuration/data, denied unauthorized access and actual supplied topology on each supported platform. Record that local Compose peers/routes are inside a plaintext trust boundary; do not claim inaccessible container IPs or require continuous topology monitoring as a default feature.
- [x] [Issue #27](https://forgejo.creatidy.com/Creatidy/foundry/issues/27): on ROG WSL2 / Docker Desktop, verify a complete stopped-state backup, production-image upgrade (`f96d58e` schema 4 to `f23ac35` schema 6), and restore into a separate volume using the old image and worker state. The post-upgrade audit record and worker pairing are not present after rollback. This is disposable-state evidence, not an in-place downgrade, automatic rollback or guarantee for other deployments.
- [ ] **Advanced TLS:** separately verify operator-managed certificates, hostname and chain validation, renewal/reload, authenticated operation and secure failures for supported remote, LAN/VPN and distributed deployments. Do not require this certificate lifecycle for basic local onboarding.

## M1 — evidence integration

- [x] Provide opt-in activation via `FOUNDRY_MI_DIR` and `FOUNDRY_MI_SHA256`, protected file mounts and exact-cut checks; a manually supplied `FOUNDRY_MI_IMAGE_ID` is optional. No MI daemon or automatic refresh follows.
- [ ] Receive the actual installed producer/consumer path at the exact SR/MI/artifact revisions. Build checks and synthetic fixtures are not authenticated target-host utilization or source applicability.
- [ ] Add an opted-in retained publication refresh/update mechanism only if necessary; define schedule, one-writer custody, rollback and failure semantics before adding a service.
- [ ] Prove MI publication is consumed by SR with exact version and decision-to-evidence binding. Outage/stale/withdrawal tests retain truthful known/unknown facts.
- [ ] Keep both components independently installable.

## M2 — Kernel composition

- [x] Revalidate canonical Kernel `develop` `5e6f42906980fd42293e0dab1be3d7942532ff81`: one pull/push core, ordinary SDK and provider-qualified composition are integrated. This source research is not Foundry acceptance.
- [ ] Receive installed ordinary pull-first work through the supported Kernel core, with optional evidenced managed push. Neither a specific harness, Console nor strict Router gateway interception is a basic prerequisite.
- [ ] For a requested strict routing/pin/admission/no-hidden-call profile, prove exact harness/Router/version compatibility or refuse it. Kernel #52 is retired wontfix, not completed or an initial acceptance gate.
- [ ] Preserve workspace ownership, scoped credentials, native filesystem SQLite constraints and non-root execution.
- [ ] Compose Kernel's existing trusted-local owner/worker capabilities without inventing an HTTP daemon, exposing trusted controller objects or opening active SQLite. A resident/container deployment requires an actual need and accepted producer/security contract, not symmetry.
- [ ] Prove approved work -> supported execution -> exact verification and independent review/remediation -> acceptance, with original budgets, explicit cost unknowns, STOP/settlement and recovery. Add route facts only where evidenced. Kernel #60 remains open despite integrated #105/#133; its complete composed matrix and live acceptance are not established.

## M3 — Console integration and user acceptance

- [x] Revalidate Console `develop` `8f68259e8353d5c480d79598c28687079ad8eb14`: authenticated local application/sessions, Router observer foundation and optional read-only Kernel proposal view exist; it is not merely a scaffold.
- [ ] Adopt actual source-owned interfaces and supported authorization; do not read producer databases. Kernel's inherited local descriptor and MI's offline read-only operator contract are not browser/network services.
- [ ] Receive Console multi-producer freshness, recovery, security and installed compatibility under Console #34. Preserve independent Router-only usefulness; all Kernel commands currently remain unavailable, and Console login grants no producer authority.
- [ ] Provide coherent onboarding/update guidance without copying credentials or conflating Console login, Router observer/admin/inference credentials and Kernel capabilities.
- [ ] Test on native Linux and standard Docker Desktop/Windows/WSL2 with no forced global settings.
- [ ] Define pinned release bill of materials, supported upgrades, rollbacks, back-ups and recovery.

Individual product issues are not made ineligible merely because a downstream Foundry acceptance milestone is unfinished. Explicit owner authorization and canonical producer evidence control acceptance.

## Issue #31 pilot preflight (2026-12-06)

**Blocked before execution.** [Foundry #31](https://forgejo.creatidy.com/Creatidy/foundry/issues/31)
requires a Console-configured, scoped Kilo launch and automatic confirmation of
the target used by that run. Closed upstream issues do not establish that path.

- [Console #56 / PR #57 receipt](https://forgejo.creatidy.com/Creatidy/creatidy-console/issues/56#issuecomment-25362):
  canonical `develop` at `744a459fa0dc85c798e8c843608320382920c8eb` provides an
  authenticated, persistent profile with an operator-entered model ID. It does
  not connect producers, hand off to Kilo, present task-fit advice, or confirm
  the target for a run. The profile is not an execution grant.
- [SR #281 / PR #282](https://forgejo.creatidy.com/Creatidy/scarcity-router/pulls/282):
  merged at `87bc785f4c55094b6e081e60b6c336d1f554753f`. Historical ROG tests used
  Linux Kilo CLI 7.8.40, SR 0.1.0 at `3d9f5888c8595a48c6b7741ef7dc1ddd0408fd6f`,
  and Strata Terminal 0.1.75.2 for streaming and a tool/result round trip.
  The scoped observer accepts the Chat Completions response ID; stock Kilo TUI
  does not deliver it to Console. Foundry's native and Compose pin
  `f23ac3569066e359bc0f7045631436a1eab64a6d` predates the merged change.
- [MI #60 completion](https://forgejo.creatidy.com/Creatidy/model-intelligence/issues/60#issuecomment-25378):
  merged at `0110f381a43492246832078ec7ebfc750cf0fad2`. Offline advice supports
  a supervised small coding trial. One direct Strata probe used 4,425 uncached
  prompt tokens; that is neither a context ceiling nor an SR-traversing sample.
  Historical SR observations are separate; SR admission and Console adoption
  were not established by that work.

Read-only reproduction on ROG WSL2 (`6.18.58.1-microsoft-standard-WSL2`), from
Foundry `cd16cae6a29e38162c7595d52048a835408b1afa`:

```sh
hostname
uname -sr
git rev-parse HEAD
ss -ltn
make runtime-check
git -C ../scarcity-router merge-base f23ac3569066e359bc0f7045631436a1eab64a6d 87bc785f4c55094b6e081e60b6c336d1f554753f
```

`make runtime-check` rejected both discovered SR installations as outside the
inspected revision set; the merge base was the old Foundry pin. Loopback ports
8080, 8787/8790 and 18887/18890 were already listening; listener presence alone
does not identify the model, grant, or readiness. `make kilo` is a standalone
SR setup, `make first-run` is direct-provider diagnostics, and `make issue-work`
is a different Kernel workflow. None substitutes for the missing handoff.

To resume, verify a supported Console-to-Kilo launch with repository-scoped
Forgejo access and automatic response-ID correlation to the scoped SR observer.
Install an inspected compatible Foundry/SR pair in separate state and on unused
loopback ports. Verify the Compact-only route and expose MI advice or its exact
limits in Console before attempting the local patch and its focused checks.

### Native Router increment

Foundry can use the inspected SR `87bc785f4c55094b6e081e60b6c336d1f554753f`
checkout explicitly. This does not update the default install or Compose pin.
Use a retained checkout at the exact revision above, with SR installed from
that checkout into its local `.venv` (see the README runtime discovery rules).
For a separate native instance, choose two unused loopback ports and keep the
private state directory, runtime checkout and ports dedicated to this run:

```sh
(
    pilot_dir=$(mktemp -d) && [ -n "$pilot_dir" ] || exit 1
    export HOME="$pilot_dir" XDG_CONFIG_HOME="$pilot_dir/config" XDG_DATA_HOME="$pilot_dir/data"
    export FOUNDRY_SR_CHECKOUT=/absolute/inspected/scarcity-router
    export FOUNDRY_NATIVE_HTTP_PORT=28887 FOUNDRY_NATIVE_WORKER_PORT=28890
    runtime=$(make runtime-check) || exit 1
    printf '%s\n' "$runtime" | grep -Fx 'SR revision: 87bc785f4c55094b6e081e60b6c336d1f554753f' || exit 1
    make start
)
```

The subshell keeps the overrides out of your current shell. The ports change only the
native listeners, not the data directory; choosing separate ports alone does
not isolate state. From a second terminal run:

```sh
curl --fail --max-time 2 http://127.0.0.1:28887/healthz
nc -z -w 2 127.0.0.1 28890
```

Stop the foreground process with Ctrl-C; neither port should appear in
`ss -ltn` afterward. On ROG WSL2, an isolated launch
of SR 0.1.0 at the exact revision above returned HTTP 200 on an unused loopback
port and accepted a TCP connection on its separate worker port. Both ports
closed after SIGINT; temporary state was removed. No admin claim, profile,
grant, model request, Console patch or deployment change was made.

This verifies native startup and cleanup, not the Console workflow. For a
future run, keep a list of its dedicated processes, state paths, ports and
grants. On rollback stop only those processes, revoke only those grants, retain
the requested patch and sanitized evidence, and remove only the explicitly
identified pilot state. Do not touch existing services, volumes or credentials.

## Manual local acceptance (2026-12-07)

The operator reported a successful inference on public Foundry issue #5 through
the Router visible at `127.0.0.1:8787` on ROG WSL2 (SR `87bc785`, Strata Qwen4
Compact). The response did not meet the Polish-language requirement. This
confirms the real inference path, not output quality or the Console, Kilo,
Kernel or MI workflows.

The operator found the manual setup too complex, especially pasting authorization
JSON. For guided setup, selecting a model should be enough for Foundry to request
a scoped client grant from Router. Keep the scope visible without exposing JSON
as a required input, and keep paid fallback off for this local path.

### Kilo CLI follow-up

- [ ] Make thinking-level selection work in Kilo CLI through the installed
  Router and Strata Compact, with the same supported choices as the direct
  Strata connection. Verify that changing the level reaches Strata and that
  it still works after a tool call. Do not list levels that the route cannot use.
- [ ] Complete a standard Kilo coding turn through Router, including the
  request after a tool result. On ROG with Kilo 7.8.40 and SR `87bc785`, the
  first request started and Kilo proceeded to a tool call. Router rejected
  the follow-up with `unknown_parameter` at `messages[2].reasoning_content`.
  Router emits that field in assistant responses but its inbound message
  parser rejects it when Kilo sends the assistant history back. Cover that
  round trip without dropping tool results or weakening unknown-field checks.

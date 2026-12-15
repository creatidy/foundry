# Foundry

**A single, integrated environment for Scarcity Router, Model Intelligence, Creatidy Kernel and Console.**

**Foundry** is the name of the integrated **product**, not another execution engine. Its first implementation milestone packages actual existing capabilities and preserves standalone operation of all components.

Foundry is the public **deployment and integration product**. It does not own routing, public model facts, task orchestration, or operator decisions. Each source product must keep a usable standalone installation and its own contracts, state, release process, and authority.

Start on one trusted machine with **`make up` for Docker**, or **`make install` then `make start` for a fresh Linux/WSL2 checkout**. Both serve the Scarcity Router admin UI and direct worker endpoint through loopback. No `.env`, certificates or manual image hash is required. MI publication activation is opt-in. Foundry does not add an MI daemon/update job, Kernel runner or connected Console service. See [installed acceptance](#installed-acceptance) for verified scope.

Advanced and distributed deployments require explicitly selected verified TLS with operator-managed certificates; startup never silently falls back to HTTP. The experimental Windows certificate-import proposal in [PR #14](https://forgejo.creatidy.com/Creatidy/foundry/pulls/14) is superseded as default onboarding, not integrated. See the [deployment matrix and security conditions](docs/architecture.md#target-deployment-topology).

## First local model task

For **native Linux/WSL2**, use a private, unrecorded terminal yourself, not an
agent. Start with a trusted local Strata serving Qwen4 Compact with advertised
context and output limits at `http://127.0.0.1:8080/v1/models`. Foundry does
not download weights or start Strata. Use Git, uv and Python 3.12. For existing
state, review the upgrade and backup notes below before starting a new revision.

1. On a fresh checkout run `make install`, then `make start`. Keep that one
   Router running at `http://127.0.0.1:8787/admin`. If already running from
   this checkout at the pinned revision, do not start another one.
2. In the same checkout and environment in a second terminal, run
   `make setup-model`. Use the existing Router password or type `NEW` only
   for an unconfigured Router. This replaces any outstanding bootstrap claim;
   the claim stays in memory. Do not also run `make bootstrap`.
   Choose Compact (native default), then check the single-resource scope before
   confirming. Registration persists even if you decline the key. Do not edit
   Router configuration concurrently. A successful non-inference `/v1/route`
   check for the example task prints the next command.
3. `make first-task` checks again and sends one fixed request to turn sample
   report notes into a checklist. Expect `Model reply:`. No project data,
   external account, MI publication, Console, Kilo or paid fallback is needed.
   This trusts the local Strata operator; it is not independent billing proof.

After restart, use the same home and Router state. `make setup-model` now only
checks readiness; `make first-task` reuses the saved grant. Neither command
starts a server. They require the native runtime check and Linux `/proc` access
to match the state directory lease and listener to the expected executable,
arguments and checkout. These checks reduce installation mistakes, not attacks
by a local administrator or same-user process. Do not change the running
installation or files in place. Before acceptance, compare the running launch
revision and `make runtime-check` with canonical SR and verify the actual Strata
build separately. Compose, custom ports and distributed profiles are not
supported by these two commands.

Protect `~/.foundry-local-model/` (0700, local POSIX storage), including any
backups. `client.json` (0600) holds a plaintext inference secret, not an admin
password. Keep it outside shared or synced trees. If issuance is interrupted,
the client ID may be recorded without a key. Do **not** retry by deleting the
record. After confirming the request has finished, inspect Clients on the same
Router and revoke the matching key before retiring the private record. If the
outcome is unclear, stop for administrator reconciliation. Likewise revoke before
replacing a lost or obsolete credential. Recheck Strata and the resource in
Router if readiness fails; no alternate route is tried.

## Develop Foundry

In Kilo, [`/loop`](.kilo/command/loop.md) runs the Foundry development workflow.
Use `/loop 31` (or its canonical Forgejo issue URL) for one issue, or `/loop`
without arguments for the eligible Foundry queue. The command works through
ordinary reviewed PRs to `develop`; it is not a Foundry runtime feature and
does not authorize deploying or publishing pilot output.

## Run one integrated issue task

`make issue-work` runs one read-only Forgejo issue summary without Kilo or
Console. Kernel admits the task, authorizes a single delivery, and retains
the result as a local artifact. SR selects a target. Foundry requests execution of
the exact pin without fallbacks. A finished attempt is not semantic review or
acceptance of the summary. Nothing is written back to Forgejo.

Once, in a new private environment (Python 3.12 and `uv`):

```sh
uv venv --python 3.12 "$HOME/.local/share/foundry-issue-runtime"
uv pip install --python "$HOME/.local/share/foundry-issue-runtime/bin/python" \
  'creatidy-kernel @ git+https://forgejo.creatidy.com/Creatidy/creatidy-kernel.git@76572ccf817f17e2ef95063536cf4a5357c62e32'
```

For **local Compact without MI**, use the default route from `make setup-model`
and a dedicated key scoped to that route. Set `FOUNDRY_SR_INFERENCE_KEY` privately.
With the same Router running and the Kernel environment above:

```sh
FOUNDRY_KERNEL_PYTHON="$HOME/.local/share/foundry-issue-runtime/bin/python" \
FOUNDRY_RUN_ISSUE=1 make issue-work MODEL=strata-compact ISSUE=https://forgejo.creatidy.com/Creatidy/foundry/issues/1
```

This authorizes one summary. SR enforces the registered limits and grants.
Foundry accepts only the default local Compact target, never a paid fallback.
`mi_selection: null` means Foundry did not request proof of MI participation.
This mode does not disable Router policy or establish MI readiness.

For **MI selection**, leave `MODEL` unset. Foundry requires SR to verify the
client-bound projection. This does not prove which publication is active or whether
it applies to the selected target. Both `make mi-advice` and default `make issue-work`
reject Strata selections without explicit reasoning effort: the pinned SR cannot
bind them to MI. Explicit effort alone is not sufficient. [MI #80](https://forgejo.creatidy.com/Creatidy/model-intelligence/issues/80#issuecomment-26393)
found no applicable Compact input or output allowance. Do not run issue work
on Compact using #60 or #62. Ordinary `make first-task` does not require MI.

Use a provisioned SR with an [active matching MI publication](#opt-in-mi)
and an eligible executor. Supply a dedicated `FOUNDRY_SR_INFERENCE_KEY` via a
trusted secret mechanism and `FORGEJO_ACCESS_TOKEN` only for private issues.
`FOUNDRY_RUN_ISSUE=1` explicitly authorizes sending the issue title and bounded
body excerpt to the SR-selected model. It may consume the configured model's
quota or incur charges; do not use it with a paid route unless authorized.

```sh
FOUNDRY_KERNEL_PYTHON="$HOME/.local/share/foundry-issue-runtime/bin/python" \
FOUNDRY_ROUTER_ORIGIN=http://127.0.0.1:8787 FOUNDRY_RUN_ISSUE=1 \
make issue-work ISSUE=https://forgejo.creatidy.com/Creatidy/foundry/issues/1
```

The output includes the summary, Kernel store path and SR request identity.
Treat the local result as private issue data. The `mi_selection` reference is
for selection, not the execution receipt. At the pinned SR revision a normal
inference client cannot retrieve the executed-target and MI execution receipt
by request ID; the isolated rehearsal verifies both from the disposable SR
store. This workflow does not open a running Router's database.

## Optional Kilo Connectivity Setup

For development **through Scarcity Router**, run `make kilo` in the Foundry
checkout. It discovers the Linux CLI (including the VS Code WSL bundle), asks
for a dedicated Router inference key if one is not supplied as
`FOUNDRY_SR_INFERENCE_KEY`, and lists the client's logical models and verified
Compact choices. The isolated
Kilo profile has SR as its only provider. The default SR origin is
`http://127.0.0.1:8787`; set `FOUNDRY_ROUTER_ORIGIN` for another provisioned SR.

- For **Compact thinking**, use `make kilo` without `MODEL` in a terminal.
  Choose the numbered label and effort after checking the target diagnostic.
  This needs an inference key scoped to the intended local Strata resources
  on the visible Router with [SR #290](https://forgejo.creatidy.com/Creatidy/scarcity-router/issues/290)
  (included in the bundled pin), build attestation and current window, input
  and output evidence. SR fixes one effort per pin, including literal `none`
  for thinking off. Kilo uses that exact pin without an effort override;
  SR's separate `sr-effort/v1/` IDs select an effort, not a specific resource.
  Exit Kilo and
  rerun `make kilo` to refresh or change effort. Only the chosen route enters
  the temporary config. If missing or refused, check the grant, capability
  version (v1), evidence and readiness on that Router before retrying.
- `make strata-models` checks whether Strata on `127.0.0.1:8080` advertises Qwen4
  Compact and Balanced. It sends no prompt and does not change model registration.
- `make kilo MODEL=qwen4-compact` selects Compact by its exact upstream model
  ID, **only if authorized SR discovery lists it**. It never falls back to
  calling Strata directly. Strata is not Ollama. On the pinned SR, the
  `generic-openai` provider expects an origin reachable by SR. A Compose
  container's loopback is not WSL loopback. The preset requires compatibility
  evidence for feature-bearing requests; `/v1/models` does not prove streaming
  or tool use. MI needs a separate matching publication and binding.
- `make kilo MODEL=strata-compact` explicitly targets the registered local
  `strata-compact` resource with its native default (not a thinking choice)
  even before logical-model adoption. Reuse an
  inference key scoped to the local Strata route. The launcher checks the key
  without inference; Router still enforces admission when a prompt is sent.
  For an existing native Router using the `strata-local` endpoint on port
  8080, stop that Router and run
  `<Router Python> -IB scripts/refresh_strata_limits.py <Router data directory>`
  before restarting it with the same state. The command refuses to run on
  active state, reads the exact Compact model's advertised limits, and makes
  a private backup before changing the configuration. Repeat after changing
  the model's serving configuration. Discovery does not qualify reasoning
  levels or prove generation at the advertised ceiling.
- `make mi-advice MINIMUM_CONTEXT=4096` asks SR for a short text-task
  recommendation and verifies the returned MI projection. It runs no inference
  and does not claim that a particular Qwen variant is covered.

These commands are a terminal entry point, not yet actions in Creatidy Console.
They do not change global Kilo configuration or provision SR clients or sources.

### Direct login diagnostic

This setup tests direct Kilo connectivity only. It is not the integrated
Foundry workflow and does not exercise SR routing, MI or Kernel.

In a private Linux/WSL terminal, run **`make first-run`**. The terminal is the
setup entry point; no Console service is required. It starts the canonical
Compose Router in its own project and data volume, with admin at
`http://127.0.0.1:18887/admin` and a separate worker listener on `18890`. It
does not adopt the `make up` project, activate MI, or bootstrap an SR owner.
If resuming a project created with an older Router image, stop it and back up
its complete data volume before running the updated command; it builds the
current image and may change that existing state. Follow the upgrade and
recovery sequence below for the printed project rather than the default project.

1. **Connect OpenAI/Codex.** Use Kilo's own ChatGPT device login or explicitly
   choose the separately billed OpenAI Platform API key. Finish login directly
   with Kilo/OpenAI. Pick an available `openai/...` model in step 2. This first
   use runs Kilo directly against OpenAI, not through an SR worker. A login in
   the ordinary Codex profile is not used.
2. **Connect Forgejo.** Choose the repository at `forgejo.creatidy.com`, then use
   the displayed owner-only handoff to supply a new, repository-selected read
   token. Foundry generates the stdio client configuration. The token is not
   written to JSON or saved by Foundry; supply it again in a new terminal.
3. **Open isolated Kilo.** The launcher uses the Linux Kilo CLI (including the
   WSL extension's bundled binary) with private HOME/XDG directories and a
   separate workspace for the selected repository, without cloning it. Run
   `/foundry-smoke`, then `/foundry-issue <existing-number>` and approve only
   the issue read. A reply on the selected model and an actual successful issue
   tool call, not Router health or a generated profile, establish usability.

`q` pauses the wizard; run the same command to resume. State defaults to
`$XDG_STATE_HOME/foundry-first-run` or `~/.local/state/foundry-first-run`.
For isolation use an explicit private `FOUNDRY_SETUP_DIR` and, if needed,
`FOUNDRY_SETUP_ROUTER_PORT` / `FOUNDRY_SETUP_WORKER_PORT`. To stop that Router
without resetting it, use `docker compose -p <project printed by first-run> stop router`.
The wizard does not edit the existing Kilo or VS Code profile. Profile separation
is not an OS sandbox. Connecting the bundled **CLI** does not sign in the IDE panel.

## Local Docker startup

From the Foundry checkout, with Docker Engine/Compose, GNU Make and Python 3 available:

```sh
make up
```

`make up` calls `python3 scripts/local_tls_up.py --local-http`. With the default image it builds `Dockerfile.mi`, resolves the local image ID automatically, and starts that ID using a generated temporary override of the one canonical `compose.yaml`. It waits for health with a 60-second Compose wait and a 90-second startup command bound; the separate build has a 900-second bound. No reverse proxy, host networking, certificate setup or manual image inspection step is required. An independently inspected custom `FOUNDRY_ROUTER_IMAGE` must already exist locally; it is not automatically built or pulled by this path. `.env` is optional, not an onboarding prerequisite. TLS selection uses Compose's environment/`.env` precedence: effective TLS settings refuse local HTTP, including settings retained in an older `.env`. Use the explicit advanced commands below to keep TLS. A deliberate switch to plaintext requires reviewing the project, backing up, and explicitly removing its TLS settings, not ignoring them.

Open `http://127.0.0.1:8787/admin`. The direct worker endpoint is `srw://127.0.0.1:8790`, not an HTTP route or proxy. Pairing and worker authorization remain SR-owned; a listening port does not pair a worker. The container listens on `0.0.0.0` with SR's explicit `--local-container-http` mode, while both published host ports bind `127.0.0.1`. `FOUNDRY_WORKER_PORT` can change the host worker port, which is part of its credential origin. Keep HTTP port 8787 for ordinary browser access: changing only `FOUNDRY_ROUTER_PORT` remaps Docker publication but does not change SR's accepted HTTP Host authority. Programmatic remapped-port tests use SR's explicitly accepted `Host: 127.0.0.1`, not evidence that a browser works at that port.

**Plaintext trust boundary:** attached Compose peers and operator-configured routes may reach these container listeners. Loopback publication does not prove that the container is inaccessible from every other network. HTTP and `srw` provide no transport confidentiality within this accepted single-host boundary; authentication and authorization remain required. Operators are responsible for topology changes. Connections across hosts, network segments or independently configured distributed Docker environments require verified TLS, not reuse of this plaintext profile.

### First administrator

For a fresh installation only, leave the server running and personally execute this command in a second trusted private terminal:

```sh
docker compose exec router python -m scarcity_router.control_server --data-dir /data --issue-bootstrap-claim
```

This is an **owner-only normal-use step, never an agent-executed or agent-captured command**. Paste the resulting one-time claim directly into SR's onboarding form, then set the administrator password there. Do not use a recorded/shared terminal, put the claim in a URL, argument, file or log, or disable required organizational monitoring. Claims expire after 15 minutes; issuing another invalidates the previous one until an administrator exists. Do not issue one on ordinary restarts. With a custom Compose project, select that same project for the command.

Health is liveness. Confirm the `/admin` page opens and follow [First execution](#first-execution) after signing in. Useful lifecycle commands are `make ps`, `make logs` and `make down`; logs can contain sensitive operational metadata. `make down` retains the named data volume. Repeat `make up` to start again; the default path rebuilds the pinned source image, so it can need network access even on a later invocation. A failed build/start or timeout does not remove resources or roll back state: inspect before retrying. Back up before any upgrade as described below.

Compose sends `SIGINT` on stop because the SR composed server uses it for graceful shutdown. The default image includes the [SR worker-listener shutdown fix](https://forgejo.creatidy.com/Creatidy/scarcity-router/pulls/273), which lets the listener exit promptly even with an authenticated idle worker. No stop grace period is overridden. A custom image must support this stop signal independently.

## Linux / WSL2 startup

From a checkout on the Linux filesystem (for WSL2, run these in your Linux distribution, not PowerShell), use GNU Make, Python 3, Git and [uv](https://docs.astral.sh/uv/getting-started/installation/). If `make runtime-check` already finds a compatible SR runtime, skip `make install`:

```sh
make install
make start
```

Open exactly `http://127.0.0.1:8787/admin` after SR prints **server component listening**. A selected runtime and a "Starting SR" message are not readiness; failures remain visible and return nonzero. Workers on the same host can pair through `srw://127.0.0.1:8790`. Both ports must be free; stop an existing Foundry server before switching between native and Docker. Ctrl-C stops the foreground server; repeat `make start` to restart. This does not install a service or promise automatic startup after reboot. The command invokes the full composed server, not the recommendation-only `scarcity-router-server`.

### Runtime discovery

`make runtime-check` uses the same discovery as `make start` without starting a server or opening its store. `FOUNDRY_SR_CHECKOUT=/absolute/inspected/scarcity-router` selects only that checkout's `.venv`. Otherwise Foundry uses the revision named by `.foundry-runtimes/active` after an update, or `.foundry-sr/.venv` if no marker exists. An invalid or partial managed installation stops discovery. Only without a managed installation does Foundry check `../scarcity-router/.venv/bin/python` and, when `uv` is on PATH, `$(uv tool dir)/scarcity-router/bin/python`. Incompatible candidates are excluded; two compatible environments are ambiguous and refuse startup. Discovery does not change PATH, install software or replace a runtime.

Verification uses Python 3.12+, ordinary `scarcity_router.control_server` import resolution and installed `direct_url.json` checkout provenance, not the unchanged `0.1.0` version. The retained source must have canonical HTTPS origin `https://forgejo.creatidy.com/Creatidy/scarcity-router.git` and HEAD in the exact compatibility set in `scripts/local_runtime.py`. Guided setup requires the current native pin. Inclusion is a source compatibility decision, not live acceptance. Every imported package file and the effective default selector-policy asset must match that Git tree; non-editable installations must contain the packaged policy, and editable installations must retain the source example. Extra or modified code and missing/modified default assets are refused; existing user policy is not inspected or changed. Unrelated checkout docs/tests can be dirty. Non-editable `uv tool` copies are compared with the retained checkout, not assumed current from their local directory URL. Wheel-only, VCS-only metadata, uninspected revisions and other installation layouts are not yet auto-discovered.

This is an offline compatibility/provenance check under a trusted operator-controlled host, Git objects, Python/uv executables and environment, not publisher authentication or dependency auditing. `PYTHONPATH` and `PYTHONHOME` overrides are refused. Protect the runtime, dependencies, source checkout and import environment from modification, including between verification and execution. New SR revisions require explicit Foundry compatibility review and an update to `scripts/local_runtime.py`; startup never follows a mutable branch. Do not reset a checkout containing other work to satisfy this check.

### Install SR if absent

`make install` uses Git and uv to install the native SR pin `073daee247069994a9001f9b71e17b6a2e3fc811` into `.foundry-sr/.venv` on a fresh checkout. It may download Python 3.12 and unlocked build/runtime dependencies. It does not start SR, open its data, install global commands or replace standalone SR. For a separately maintained runtime, follow SR's [standalone installation](https://forgejo.creatidy.com/Creatidy/scarcity-router/src/commit/073daee247069994a9001f9b71e17b6a2e3fc811/README.md#quick-start) and keep its inspected source for discovery.

For an existing managed native installation, stop `make start` with Ctrl+C and stop all other writers, including bootstrap commands. In the same checkout with the same `HOME` and `XDG_DATA_HOME`, run `make update`, then `make start` only after success. This updates to Foundry’s approved native pin, not a moving upstream branch. It does not update Compose. If already current, it just verifies the installation.

The update locks the offline server directory, copies it to a private sibling `server-backup-*/server` and compares file contents. Protect the printed backup path as a secret. It installs alongside the old runtime under `.foundry-runtimes/<revision>` and switches `.foundry-runtimes/active` only after verification. If installation fails, inspect the reported incomplete candidate before moving it aside and retrying. Do not remove the previous runtime or the backup.

**Starting native SR `073daee` migrates schema 9 to 10**, potentially before a listener is available. To roll back, stop all writers, preserve the failed state separately, restore the complete offline backup and use the matching previous Foundry and SR versions. Never open migrated state with the old runtime. Review any credential changes since backup before resuming service.

### State and onboarding

The underlying `scripts/local-start.sh` remains available for explicitly prepared interpreter use. Startup, update and guided setup use `$XDG_DATA_HOME/scarcity-router/server` when `XDG_DATA_HOME` is absolute, otherwise `$HOME/.local/share/scarcity-router/server` with an absolute `HOME`. Keep the same environment and user on restart. Ordinary startup reuses this store in place; SR opens and migrates it. The offline `make update` backup copies the entire server directory, including sensitive identity, resource, credential and configuration data. It does not include the separate guided client secret in `~/.foundry-local-model/client.json`.

The historical duplicate-start producer-fencing defect at SR revision `c16cc1db29f3828b3f9e8d05b19e645cfb0c32b8` was fixed in [SR #253 / PR #254](https://forgejo.creatidy.com/Creatidy/scarcity-router/pulls/254), integrated at the minimum revision above. SR now acquires exclusive server ownership before opening the store or constructing the producer. A concurrent server using the same data directory is refused without fencing the running producer's snapshot/replay operations; ownership is released on shutdown or process death. Stop any pre-fix server before upgrading: it does not participate in this ownership protocol. This protection belongs to SR, not a Foundry lock, and does not block the separate administrator claim command below. A refused duplicate never adopts the existing listener. Other startup failures can still initialize or modify state; do not assume every failed start leaves durable state unchanged.

For a fresh installation only, wait for `make start` to report listening and open a second trusted private terminal in the same checkout, with the same user, runtime selection and `HOME`/`XDG_DATA_HOME`. The owner personally runs:

```sh
make bootstrap
```

Paste the resulting one-time claim into SR's onboarding form and set the administrator password there. `make bootstrap` selects the same runtime and store path as `make start`; it requires terminal input/output and an existing store, but does not prove you selected the same running server. Do not run it through an agent, a recorded terminal, or a shared channel; do not put the claim in a URL, argument, file or log. The claim expires after 15 minutes; issuing another invalidates the previous one until an administrator exists. Do not issue a claim on normal restarts.

The owner confirmed Windows browser UI access, first-admin onboarding/login and identity persistence on ROG Windows 11 / WSL2 Ubuntu with the prior launcher. This is not current clean-machine or network-boundary evidence.

### First execution

In the SR admin UI, add a provider endpoint you are authorized to use, add an enabled resource with the actual model and capabilities, and issue a separate client key with permission to use it. For a worker-backed resource, issue the pairing code in **Workers**, pair SR's worker with `srw://127.0.0.1:8790`, and run the worker with the matching adapter/resource allowed. For native SR, run `make runtime-check` in the same environment and use `scarcity-router-worker` beside the printed `SR interpreter`, not the retained old copy after an update. For Docker, use `scarcity-router-worker` from your standalone SR installation on the host. See SR's [worker steps](https://forgejo.creatidy.com/Creatidy/scarcity-router/src/commit/5bd4fa4d65028b46455f63726c2dda7b8e3ca341/README.md#worker-bridges-localhost-only-resources); no worker service is installed by Foundry. In a Chat Completions client use base URL `http://127.0.0.1:8787/v1`, a model ID returned by `GET /v1/models`, and the client key as the bearer credential. An administrator session or worker credential is not a client key. No provider or model is enabled by default. A connection test is not inference.

### Optional native MI

Native `make start` also accepts `FOUNDRY_MI_DIR` and `FOUNDRY_MI_SHA256` together. Use the protected directory/file ownership and digest rules in [Opt-In MI](#opt-in-mi), but set `trust.json`'s `publication` to the exact absolute host path `FOUNDRY_MI_DIR/publication.json`, not `/run/foundry/mi/publication.json`. The launcher validates those inputs before starting SR and passes the host `trust.json` via `--mi-config`. `FOUNDRY_MI_IMAGE_ID` is Compose-only and is refused by the native launcher.

Managed `make install` includes SR's `mi` extra. Like Compose it pins MI `d65891668b7e79f7b666c021f02a1b4bf8c4ca9c`. Native installation checks Git origin, commit metadata and installed source files against the pinned package manifest. For a managed base-only Router with existing state, follow the offline `make update` procedure above even if SR is already current. This prepares a separate runtime directory, not another running Router. Legacy base-only startup still works without MI. Standalone interpreters remain operator-managed; their launcher checks availability only.

Omitting both variables leaves native MI off. Startup does not create a cut, infer model bindings or fetch updates. Keep native and container trust documents separate because their publication paths differ. SR performs full activation validation; failure does not imply unchanged durable state. Neither installation nor `make setup-model` establishes MI readiness for Strata Compact: the [producer evidence gap](https://forgejo.creatidy.com/Creatidy/foundry/issues/44) requires a matching input or output allowance and independently trusted publication, not #62 usage observations. Do not proceed to the Compact issue workflow on that evidence.

## Repositories and ownership

| Component | Canonical Forgejo repository | Foundry role |
| --- | --- | --- |
| Scarcity Router | `Creatidy/scarcity-router` | The first existing server; gateway, private source state, admission and capacity |
| Model Intelligence | `Creatidy/model-intelligence` | Existing library/public-evidence producer and immutable publication; no invented daemon |
| Creatidy Kernel | `Creatidy/creatidy-kernel` | One work-control core for cooperative pull and supported managed push; existing harnesses execute work |
| Creatidy Console | `Creatidy/creatidy-console` | Authenticated local application, Router observer foundation and optional read-only Kernel proposal view; not full cross-product control |
| Foundry | `Creatidy/foundry` | Product-level versions, configuration, Compose, integration acceptance and update procedure |

`Infrastructure/creatidy-onprem` remains the separate, private owner of deployment-specific hosts, proxying, TLS infrastructure and secrets. Foundry must not require that repository. GitHub is a read-only mirror, not a canonical dependency or publishing target.

Canonical source research on 2026-11-13 verified Kernel `develop` at `5e6f42906980fd42293e0dab1be3d7942532ff81` and Console at `8f68259e8353d5c480d79598c28687079ad8eb14`. Kernel's ordinary SDK and provider-qualified composition are integrated, not merely planned; [Kernel #60](https://forgejo.creatidy.com/Creatidy/creatidy-kernel/issues/60#issuecomment-22066) still leaves full installed acceptance unverified. Basic pull does not require strict Router gateway compatibility, a particular harness or Console. MI utilized-reference retention is delivered, while [#55](https://forgejo.creatidy.com/Creatidy/creatidy-kernel/issues/55) direct-content expansion is optional. Console has its own login/sessions, but no enabled Kernel commands; its optional proposal view uses a trusted Linux supervisor's inherited descriptor, not a Kernel HTTP server or active SQLite access. [Console #34](https://forgejo.creatidy.com/Creatidy/creatidy-console/issues/34) retains outstanding multi-producer/recovery acceptance. None of these source receipts establishes Foundry target-host integration. See [architecture](docs/architecture.md#verified-kernel-and-console-boundaries) for pinned sources and limits.

## Advanced verified TLS

Build explicitly first; advanced startup uses `--no-build --pull never`:

```sh
make build
make tls-up LOCAL_TLS_PROJECT=your-tls-project FOUNDRY_ROUTER_HOST=router.example.com FOUNDRY_TLS_DIR=/absolute/protected/tls
```

`make build` always builds the current `foundry-sr-mi:23f87e3-local` image,
regardless of `FOUNDRY_ROUTER_IMAGE` in the environment or `.env`. Startup still
uses the selected runtime image; if an older or custom image is selected, this
build does not replace it or make the new image active. Inspect the selected
image and state before startup, particularly when recovering an older backup.

`make tls-up` calls `scripts/local_tls_up.py --tls` and generates an override of canonical Compose. Supply an existing publicly trusted hostname-matching chain and key as `server.crt` and `server.key` in that absolute directory, readable by the non-root container. `FOUNDRY_ROUTER_HOST` and `FOUNDRY_TLS_DIR` can come from the invoking environment/Make command line or `.env`, resolved by Compose with its normal precedence. Startup adds the operator's primary GID for ordinary Docker, or container group zero for the standard same-user rootless Docker mapping, based on the selected engine's security options. Remote daemons and custom user-namespace mappings are not validated by that choice. Protect directory ancestry and key custody; do not commit certificates, keys or credentials. No certificate issuance, renewal or trust-store modification is performed. A private CA requires a separately accepted trust-bootstrap path; do not bypass verification.

The override replaces local plaintext mode with TLS on both the HTTP and direct worker listeners, configures verified reload hostnames and an HTTPS healthcheck, and maps the certificate hostname to container loopback only for that probe. Client DNS and trust still need correct independent configuration. Both host publications remain loopback; this command does not itself expose a cross-host service. Distributed exposure requires an explicitly reviewed network/client configuration with hostname and chain verification, not a proxy added by default. There is no silent TLS-to-HTTP fallback.

Startup checks directory/file readability, not a full host-side chain/hostname validation or a target acceptance receipt. SR owns TLS initialization and verified reload; health is not authenticated operation. Without MI, advanced startup does not wait for health. Confirm actual listener health, authentication and secure failures separately. Protect files from concurrent changes between checking, mounting and reload.

For the existing public-CA files, optional checks use the same generated advanced TLS model:

```sh
make preflight FOUNDRY_ROUTER_HOST=router.example.com FOUNDRY_TLS_DIR=/absolute/protected/tls
make tls-check FOUNDRY_ROUTER_HOST=router.example.com FOUNDRY_TLS_DIR=/absolute/protected/tls
```

`preflight` checks file presence/readability only. `tls-check` checks the exact HTTP/worker TLS argument shape and performs a bounded in-memory handshake using host default trust roots, including key, chain, validity and hostname; encrypted keys refuse without a prompt. Neither starts a listener or runs automatically on `make up`/`make tls-up`. Host trust is not container/browser trust, and the check does not establish revocation status, future validity, container read access, authentication or target acceptance. Its handshake limits do not bound certificate loading or captured Compose output. Protect input files, environment and `.env` from disclosure or concurrent changes. This public-CA check is not the explicit-leaf validation used by `local-tls-up`. `make config` validates only the canonical base, not a generated TLS/MI override or a running service.

TLS commands require an explicit `LOCAL_TLS_PROJECT` and refuse existing project containers, networks or volumes unless the operator also supplies matching `LOCAL_TLS_ADOPT_PROJECT`. Adoption permits reuse, modification or recreation, not proof of ownership. Inspect state and back up before adoption; use `COMPOSE_PROJECT_NAME=your-tls-project make down` to stop that project without deleting its data volume. Direct Compose startup/restart omits the generated TLS and MI choices; repeat the appropriate guarded command with the same settings. Never replace a TLS project with `make up`, which selects plaintext.

## Windows Prerequisites

### Legacy guarded TLS entrypoint

**Deprecated, unverified legacy path, not current onboarding:** `scripts/windows-first-run.ps1` and its TLS helpers retain old-layout Compose/hash guards. They are not adapted to the new local HTTP topology; do not run them as a workaround or update guard hashes to bless it. The default local Docker path above needs no certificate import or manual image hash. Foundry automation never issues or captures an administrator claim.

Retain the legacy security lessons when assessing any future Windows integration: compare the actual selected WSL/Linux engine with the fixed Docker Desktop pipe, do not infer engine identity from a WSL2 marker, and treat matching engine/container identities as point-in-time evidence under a trusted host rather than a lock or protection against administrators. Unattached volumes remain ambiguous and require inspection, not automatic deletion/regeneration. Public certificate equality is not private-key custody or browser trust.

Docker Desktop can create a WSL bind alias whose ancestry bypasses the original `0700` parent. Matching device/inode at an alias does not prove the container still holds that mount; the alias may have been remounted after the container bound an older key. The legacy bind-mounted path therefore remains refused. A managed named volume avoids that particular host bind but does not establish an accepted Windows installation, safe adoption or browser trust. Never bypass browser warnings or silently modify trust stores, global settings or execution policy.

From native PowerShell on Windows, run `powershell.exe -NoProfile -File .\scripts\windows-prerequisites.ps1` from this repository. The diagnostic checks WSL status/version and the local Docker Compose CLI, suppressing their output. By default it skips the Docker engine probe and exits nonzero because engine access remains unverified. After independently reviewing the selected Docker context, explicitly run `powershell.exe -NoProfile -File .\scripts\windows-prerequisites.ps1 -CheckEngine` to query the configured engine. The selected endpoint may be remote: the script warns before the request and does not display the endpoint. Opt-in exit 0 means only that all commands returned successfully, not that Foundry is ready. The Compose version check is a local CLI operation for standard Docker, but executes `docker.exe` from `PATH` and its plugin: use trusted executables and configuration. Each started command has a 10-second wait limit, after which the diagnostic attempts to terminate it and waits up to two more seconds; termination of descendant processes is not guaranteed. Status queries may cause underlying Windows services to initialize. The diagnostic does not inspect the reported WSL version or verify a WSL 2 distribution, engine identity, location or OS, Docker Desktop identity, image provenance, TLS, authentication, or actual Foundry operation.

This is not an installer or start command: it creates or adopts no Foundry resources, makes no trust changes, generates no keys or certificates, and does not fetch or install software. Windows/WSL first-run and browser trust remain unverified and incomplete. The advanced Linux local-test workflow below requires its own Linux prerequisites, verified image and explicit client trust; the public-CA Compose path above requires independently provisioned certificates. Neither path is automatically configured by this diagnostic.

Windows PowerShell may refuse `-File` from a WSL-backed UNC path with `AuthorizationManager check failed`, even where a displayed execution policy appears permissive. This diagnostic does not change or bypass execution policy. Use a trusted, locally available checkout at a Windows path only when permitted by your organization's policy. On an unexplained native launch failure, timeout, endpoint-protection warning or policy refusal, stop and preserve the evidence; do not retry with encoded commands, alternative wrappers, execution-policy bypasses or security exclusions. Native testing requires a separately approved bounded plan. Prior mock results do not prove the normal `-File` invocation is allowed.

## Local test leaf

On Linux, an operator can explicitly run `make local-tls-init TLS_DEST=/absolute/private-parent/new-directory`. The existing parent must be operator-owned with mode `0700`; the destination must not exist. Directory ancestry is checked, symlinks and unsupported filesystem ACLs are rejected. The command requires Python 3, OpenSSL and `/proc/self/fd`, and creates `server.crt` and `server.key` with mode `0640` in a new mode `0750` directory, owned by the operator's primary group. The private parent prevents traversal by other host users. It prints the certificate's SHA-256 fingerprint. Verify that fingerprint through a trusted channel; **do not trust an unverified certificate**. The local filesystem and operator are assumed trusted, not an unauthenticated network.

This is a 30-day self-signed leaf for the numeric IP `127.0.0.1`, not a CA. Direct leaf trust is only for explicitly configured test clients; browser support is not claimed. Generation does not install trust, configure Compose, start a server, or renew certificates. The optional `make tls-check` uses host default trust and is not a prerequisite for this local self-signed leaf path.

For an explicit Linux test runtime, build first and select all leaf settings on the command line; `.env` is not required:

```sh
make build
make local-tls-up LOCAL_TLS_PROJECT=your-unique-test-project TLS_DEST=/absolute/private-parent/new-directory FOUNDRY_TLS_DIR=/absolute/private-parent/new-directory FOUNDRY_ROUTER_HOST=127.0.0.1
```

`TLS_DEST` and `FOUNDRY_TLS_DIR` must name the same protected leaf directory. The explicit project overrides Compose's default name. Existing project resources and resolved network/volume names refuse startup without matching adoption acknowledgment; Docker discovery failures also refuse. The generated override selects the standard local Docker/rootless readable group described above, TLS on both listeners and the leaf as each listener's reload trust; only the healthcheck receives `SR_HEALTHCHECK_CA`. No system trust store is changed, and other clients need their own verified explicit leaf trust. Use `COMPOSE_PROJECT_NAME=your-unique-test-project make down` to stop that project. This command does not perform onboarding or satisfy M0 acceptance. Normal `make up` remains certificate-free local HTTP; `make tls-up` is the separate existing public-CA path.

To rerun local startup against an existing project, an operator must first inspect its containers, networks, volumes and data and explicitly acknowledge adoption on that invocation by also setting `LOCAL_TLS_ADOPT_PROJECT=your-unique-test-project`. The acknowledgment must exactly match `LOCAL_TLS_PROJECT`. It authorizes Compose to reuse and potentially modify or recreate existing project resources, including persistent data volumes; the check does not prove ownership. Never use it for a project whose resources must not be touched. The local override is temporary, so normal `make up` is not a local-TLS restart procedure. Adopting an MI-enabled project without the MI variables can disable MI; check the configuration before adoption.

The SR container can read the key through the read-only mount; processes with the operator's group *inside that container* can also read it. Host root, Docker administrators, and other privileged actors are outside this isolation boundary. Neither project discovery nor the filesystem check is atomic with Docker startup: concurrent creation or modification can defeat the checks, so coordinate other Docker operators and protect the files from concurrent modification. Docker user-namespace remapping or a remote daemon may prevent access and are not validated. No automatic renewal or Windows/browser support is provided.

The HTTP listener serves admin/control and inference together; the worker protocol uses its separate direct listener. Only the explicit local HTTP profile permits their plaintext container binds. Authenticated onboarding and real inference must be validated separately. There is no automatic certificate bootstrap or background renewal in M0.

## Opt-In MI

The default `Dockerfile.mi` builds the composed server from canonical SR commit `23f87e3b289256de213dcb27ae349d32313956d1` with SR's MI dependency pinned to canonical MI commit `d65891668b7e79f7b666c021f02a1b4bf8c4ca9c`. The build checks both commit identities. This SR revision includes [route-scoped grants](https://forgejo.creatidy.com/Creatidy/scarcity-router/pulls/293) and [session-bound CSRF for machine administrators](https://forgejo.creatidy.com/Creatidy/scarcity-router/issues/297). Installing the MI dependency does not activate a publication: `make up` needs no MI inputs for ordinary use. The base image, OS packages and other Python dependencies are not locked; this is not a reproducible or released image. The stock upstream SR Dockerfile does not install MI. Earlier image evidence applies only to the revisions tested.

Prepare a separate operator-owned absolute directory under an operator-owned mode `0700` parent, following the same protected ancestry rules as the local leaf. The MI directory must be mode `0750`, owned by the operator's UID and primary GID, with exactly named `trust.json` and `publication.json` regular, single-link files owned by that UID/GID and mode `0640`; symlinks and ACLs are refused. Create a valid SR `--mi-config` document with its `publication` set to `/run/foundry/mi/publication.json`, and independently review its reference, scope and exact model bindings against the actual publication and SR catalog. The complete strict schema is defined by SR's `scarcity_router/mi_server_config.py`; the upstream `tests/test_mi_server_config.py` and `tests/test_mi_consumer.py` provide synthetic examples, not real model facts. Do not derive trust merely from an unverified publication.

Opt in on any Compose startup path with `FOUNDRY_MI_DIR=/absolute/protected/mi` and `FOUNDRY_MI_SHA256=<independently-reviewed-lowercase-cut-sha256>` in the invoking environment or Make command line. Native MI uses the distinct host publication path documented above. For example:

```sh
make up FOUNDRY_MI_DIR=/absolute/protected/mi FOUNDRY_MI_SHA256='<reviewed-cut-sha256>'
```

Replace the digest placeholder before use. `FOUNDRY_MI_IMAGE_ID=sha256:<independently-verified-local-image-id>` is an optional assertion, not a mandatory manual step. Startup resolves the selected local image ID automatically and, if an assertion is supplied, requires equality. MI-enabled TLS startup also requires a declared image healthcheck. Identity equality and a healthcheck do not authenticate image provenance. The cut digest must match both `trust.json`'s `reference.sha256` and the exact publication bytes. Missing/partial MI inputs fail closed; omitting all MI variables leaves publication activation off.

The generated override binds only `trust.json` and `publication.json` read-only, adds `--mi-config`, selects the standard local Docker/rootless readable group described above and disables automatic restart. SR performs full schema/publication validation on activation; Foundry's preflight does not replace it. Local HTTP startup uses `up --wait --wait-timeout 60`; both MI-enabled startup transports also use `--force-recreate` so replacement file binds take effect. The startup command has a 90-second bound. A nonzero exit or timeout means startup was not confirmed, not that resources or state were rolled back. The image healthcheck proves liveness only. Keep MI settings on every restart; starting without them can disable MI.

GNU Make expands dollar signs in command-line variable assignments. For a literal `$NAME` or `${NAME}` in the MI directory name, quote the assignment against shell expansion and double the dollar for Make, for example `make local-tls-up 'FOUNDRY_MI_DIR=/absolute/private/$$NAME'` or `make local-tls-up 'FOUNDRY_MI_DIR=/absolute/private/$${NAME}'`, with the other required variables supplied separately. Alternatively, pass a shell-quoted inherited environment value, for example `FOUNDRY_MI_DIR='/absolute/private/$NAME' make local-tls-up`; do not double the dollar in that environment value. These are literal path examples, not suggested storage locations.

The independent digest check is a startup check, not publisher authentication or a continuous monitor. Manual `docker start` or `docker restart` bypasses it even though automatic restart is disabled; repeat the selected guarded startup path, with explicit project adoption for existing TLS projects. SR's administrator-only `/control/mi/reload` reads mounted files independently and does not repeat Foundry's external digest check. In-place writes can be visible to SR; atomic replacement of a host file does not update its existing file bind. Review and protect inputs before any reload, coordinate operators and recreate through guarded MI startup for replacement files. Checking and mounting are not atomic; a read-only container mount does not prevent host writes. The added container group can read these files; Docker administrators and host root remain outside the boundary. Authenticated utilization and execution on a target host still require separate acceptance; this adds no MI daemon, automatic updates or invented model bindings.

## Upgrade, backup and recovery

The default image at SR `23f87e3` uses server-store schema 9, as do `4925274` and `87bc785`, while historical SR `f23ac35` uses schema 6 and `f96d58e` uses schema 4. Opening older state can migrate it. Equal schema numbers do not establish that an older server safely understands newer route-scoped grants: do not point an older binary at state used by the new server. Current SR can validate worker TLS before opening the store, but opens and migrates the store before HTTP TLS initialization and listener binding. If MI is enabled, the current server activates it after binding the configured sockets and before serving traffic. A failed startup or health wait is not evidence of unchanged data and does not trigger rollback.

1. Identify the exact project, old image and state volume, stop its router (`docker compose stop router`, selecting the same project when nondefault), and verify it is stopped before updating or rebuilding. Coordinate workers and unresolved execution; stopping is not rollback of external effects.
2. Make and verify an offline backup of the entire `/data` volume, not just one SQLite file, with permissions and all identity/configuration/worker state intact. Retain the old inspected image, exact settings and separately protected MI/TLS inputs and keys. Backups contain credentials/private data; do not upload or expose them. Foundry supplies no automated backup/restore command or proven recovery service.
3. Only after the backup is verified, update the selected source/image and use the appropriate startup path. Inspect migration, authentication, retained identity/configuration and actual operation. Neither Compose health nor synthetic migration fixtures establish a safe upgrade on the target host.
4. For rollback, stop the new server and preserve its data for investigation. Restore the verified pre-upgrade backup into a separate recovery volume/location and select the compatible old image/configuration; never point an older binary at newer state or edit version markers. **Restoring the old backup loses writes made after that backup**, including new grants; separately revoke or reconcile any credentials and external effects as appropriate. No automatic downgrade, merge of histories or lossless rollback is promised.

Workers own separate credentials and runtime state; preserve those separately where installed. Worker credentials are bound to the exact `srw`/`srws` origin, including scheme and port. Changing TLS to local plaintext is not an automatic identity migration: follow SR's supported pairing procedure for the new origin, retaining the old state/settings for rollback. Never edit stored origins or transfer private credentials to make a transport change appear seamless.

The [production-image recovery receipt in #27](https://forgejo.creatidy.com/Creatidy/foundry/issues/27#issuecomment-23027) verifies the `f96d58e` to `f23ac35` upgrade and restoration of schema 4 on ROG WSL2 / Docker Desktop with disposable state. It used verified TLS for the historical image and the explicit local HTTP profile for the new one, with a separate worker pairing for the new origin. The historical worker listener needed a longer stop window in this run: with `SIGINT`, `docker compose stop --timeout 10 router` exited cleanly in about six seconds. Confirm the old container is stopped before archiving; this is not a recommendation to change the current Compose stop policy. MI publication activation, real-provider data and other upgrade pairs are outside this receipt.

Do not delete the named volume with `down -v` to repair startup. Native startup uses its own data path and explicit compatibility set; an image pin is not evidence of a compatible native installation, and no two controllers may share one live store. Verify recovery for your exact deployment and backup before relying on it.

See [architecture](docs/architecture.md), [milestones](docs/milestones.md), and [repository migration](docs/repository-migration.md).

**Publishing status:** The bootstrap is published in canonical Forgejo at `Creatidy/foundry`. Publication does not establish integrated operation or production readiness.

## Principles

- One product-level install; **not four mandatory daemons** or four shared databases.
- Composed operations must not silently modify product policy or delegate user authority.
- Security boundaries do not follow Docker network labels; network and TLS assertions require evidence.
- Pin component versions and retained evidence independently; do not ship mutable `latest` as accepted release provenance.
- Standalone remains fully functional. Integration unlocks cross-component workflows only when exercised end-to-end.
- Avoid extra controllers, certificate authorities, reverse proxies, message brokers, Docker socket access and new credential stores absent a verified requirement.

## Installed acceptance

The [R61 production receipt](https://forgejo.creatidy.com/Creatidy/foundry/issues/1#issuecomment-22387) covers ordinary `make up`, loopback publication/restart, and authenticated synthetic SR–MI execution over the direct worker publication with MI opted in. [Issue #1](https://forgejo.creatidy.com/Creatidy/foundry/issues/1#issuecomment-22585) integrated that implementation. The separate [six-phase R61 receipt](https://forgejo.creatidy.com/Creatidy/foundry/issues/1#issuecomment-22350) used instrumented test images. See [#5](https://forgejo.creatidy.com/Creatidy/foundry/issues/5) for accepted local installation and platform boundaries, and [#27](https://forgejo.creatidy.com/Creatidy/foundry/issues/27) for the production-image recovery test. See [host acceptance controls](docs/issue-1-host-acceptance.md) and `AGENTS.md` before any host-sensitive execution.

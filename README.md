# iya-pep

The [iya-sts](https://github.com/rcbj/iya-sts) remote Policy Enforcement Point, embedded in a Node.js application.

It is the shared PEP for the Node.js authentication libraries: [`oidc-caep-risc`](https://github.com/rcbj/oidc-caep-risc-nodejs), [`saml2-sp`](https://github.com/rcbj/saml2-sp-nodejs), [`wsfed-caep`](https://github.com/rcbj/wsfed-caep-nodejs) and [`gnap-caep-risc`](https://github.com/rcbj/gnap-caep-risc-nodejs). Each library depends on it and enables it from its own configuration, so an application does not normally use this package directly. The design is in [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206). The Java counterpart is [`iya-pep-java`](https://github.com/rcbj/iya-pep-java) and the Rust counterpart is [`iya-pep-rust`](https://github.com/rcbj/iya-pep-rust).

## Modes

- **`central`:** every decision is an AuthZEN evaluation (`POST /access/v1/evaluation`) at iya-sts. An optional Permit cache (`permitCacheMs`, at most 60 s) is off by default.
- **`local`:** a lightweight XACML 3.0 engine decides in process. It holds only the bound application's policies (`GET /xacml/pep/policies?scope=bound-application`) and the realm's AuthZEN catalogue. It refreshes them when a `pep-policies-changed` Shared Signals event arrives, at `fallbackPollMs` (5 minutes) otherwise, or at `pollIntervalMs` (15 s) when the host has no signal stream.

Both modes take the same AuthZEN-shaped request and give the same answer. `local` maps an evaluation through the catalogue exactly as the service does, and its engine is held to the service's conformance corpus.

## Policy revisions (`local` mode)

The service numbers every change to a realm's policy repository with a revision that only rises ([iya-sts #2352](https://github.com/rcbj/iya-sts/issues/2352)). The policy pull carries the repository's `revision`, a `revision` on each policy, and a `Policy-Revision` header on the 200 and on the 304. Two pulls can be answered by two nodes a moment apart, so the older answer can arrive second; `local` mode uses the revision to tell them apart.

- **An older set is not installed.** A set whose `revision` is lower than the one held is discarded and the held set kept, unless the service has really gone back (below). This is not an error: a process warning (code `IYA_PEP_POLICY_REVISION`) is emitted once when a run of refusals of one revision and token starts, not at every poll, and `status().lastError` and `pullFailures` do not change. A set at the held revision under a different sync token IS installed and its token adopted, since the service moves the token without a new revision for a change that alters no decision (a description, an orphan mark).
- **Each document keeps its highest revision.** If a newer set carries a copy of a policy older than the copy held, the held copy is kept. The check runs whenever the answer numbers its documents, even with no top-level `revision`; then the held sync token is kept too, so the next pull asks the same question.
- **A 304 raises the held revision** to its `Policy-Revision` when that is higher. A lower one is not followed, until the service is seen to have gone back (below).
- **When the service's revision really goes down.** Two server events lower the revision legitimately: a postgres or MariaDB restore from backup rolls the counter back with the policies, and a memory-store server starts numbering near 1 again when it restarts. A PEP that refused forever would keep enforcing the pre-restore policies, or report "not current" at every heartbeat, while looking healthy. So:
  - **Three answers in a row that agree** (`RESTORE_AGREEMENTS`, 3) on the same lower revision and the same sync token are taken as the service itself. On the third, the set is installed as the server sends it, its revision becomes the held one and the per-document revisions are replaced, not merged; for a 304, the held revision is lowered to its `Policy-Revision` and the per-document revisions are forgotten, since they came from the old numbering. Pulls run one at a time, so a lagging node can leave at most one stale answer between newer ones: any answer that does not agree (a newer set, another revision or token, a 304 at the held revision) ends the run and the count starts again. The adoption is emitted as a process warning (code `IYA_PEP_POLICY_REVISION`) once. After a restore, a PEP therefore follows the server within three poll intervals (or `pep-policies-changed` refreshes).
  - **A full pull is authoritative**: a pull that sends no sync token installs whatever the server answers, at the server's revisions, with no comparison. In this package the only full pull is the first one, at `start()` or the first `pullNow()`; there is no public way to force one later, so the other escape is a restart of the host process.
  - **Two answers at the same revision under different tokens**: the later-installed one's token is kept. Pulls are serialised, so that is the later-issued answer whenever the server issued them in the order they were asked; if not, the next poll sends that token as its `If-None-Match` and the server's 200 repairs it.
- **A 503 `temporarily_unavailable`** (the service is still numbering a change) is not an error either. The held set is kept, and the loop pulls again after `Retry-After`, or at the next poll if that is sooner, and never within one second.
- **The heartbeat reports `policyRevision`**, the revision held, or `null` when none is held. A PEP that reports one is current only when it holds the service's sync token and its revision.
- **`status().policyRevision`** is the revision held, read only, or `undefined`.
- **A server that sends no revision** is followed by its sync token alone, exactly as before; `policyRevision` stays `undefined` and the heartbeat reports `null`.
- **The compare and the install are one step.** A pull's answer is weighed against the set held when the answer arrives, and installed in the same synchronous step, with no `await` between them. A poll and a `pep-policies-changed` refresh resolving in either order end on the newer set.

`central` mode pulls no policies, so none of this applies to it: it holds no revision, its heartbeat sends no `policyRevision`, and its Permit cache is dropped on a `pep-policies-changed` event as before. `local` mode has no Permit cache, so no cached Permit can outlive an install.

## Use

```ts
import { access, create, pepConfig, user } from 'iya-pep';

const config = pepConfig(
  'pep-orders',
  'local',
  '/etc/app/pep-key.pem',
  'https://sts.example/realm/shop',
  'orders',
);
const pep = create(config);
await pep.start();

const subject = user('alice', claims);
const decision = await pep.decide(subject, access('read', 'order', '42'));
const status = decision.httpStatus(); // 200 for a Permit, 403 for anything else

pep.onPolicyEvent(eventPayload);
```

- **The subject** is a claims map the host library builds from its own sign-in. Only the claims the realm's catalogue declares are sent, because the service refuses an evaluation that names any other.
- **`decide` never fails, and every failure is a 403.** No policy held yet, a service that cannot be reached or answers badly, an engine fault, or a failure while deciding is `Unavailable`, never a Permit. `Decision.httpStatus()` is 403 for it as for a Deny (200 only for a Permit).
- **A cached Permit does not outlive an outage.** In `central` mode with `permitCacheMs`, a failed evaluation or a failed heartbeat drops every cached Permit, and none is served until the service answers an evaluation again.
- **A cached Permit does not outlive a policy change.** `onPolicyEvent` drops every cached Permit, and so does a failure. A decision that was already asking the service when the cache was dropped returns its answer to its own caller but does not cache it, because that answer may have been made under the policy the event replaced.
- **The Permit cache is bounded.** It is keyed by the whole evaluation (subject, its declared claims, action, resource and context), so one subject's Permit is never another's. It holds at most `permitCacheMaxEntries` Permits: a hit makes an entry the most recently used, and an insert past the limit drops the least recently used. An expired entry is never served; expired entries are dropped at each insert (a few from the least recently used end) and all of them on each tick of the background loop.
- **Obligations:** a Permit carries only obligations of the types named in `supportedObligations`. Anything else turns the Permit into a Deny.

## Concurrency

One `Pep` is shared by the whole application: create it once and call it from every request handler. Node runs JavaScript on one thread, so there is no data race, but a request handler's `await` lets others run, and the PEP is written for that:

- **`decide()` may be called concurrently**, any number of times, for any subjects. Each call gets the answer for its own subject and access. Concurrent decisions share only the Permit cache, whose key is the whole evaluation.
- **`onPolicyEvent()` may arrive at any time**, including while decisions are asking the service (see the Permit cache above).
- **Pulls run one at a time, in the order asked.** A `pullNow()` while the loop is pulling waits for it and then pulls from what it installed, so an older policy or catalogue is never installed over a newer one (unless three answers in a row agree that the service went back); and each answer is weighed against the repository revision held when it arrives (see *Policy revisions*).
- **`start()` and `stop()` run one at a time, in the order called**, from anywhere. Two starts register once and run one loop; a stop waits for a start under way and stops the loop it began; a start called during a stop starts again once the stop has finished. The PEP ends in the state of the last call, with at most one loop.
- **What is per process:** the cache, the token, the counters and the loop belong to one `Pep` in one process. Several processes (a cluster, several containers) each run their own `Pep`; nothing is coordinated between them, so each must be handed the `pep-policies-changed` events itself.

## The PEP's credential

The PEP has a key of its own: EC P-256, or RSA of 2048 bits or more. With it, the PEP signs an RFC 7523 self-assertion through the `sts-remote-pep` client and gets a DPoP-bound token for each audience: `xacml:pep`, `xacml:pep-audit` and `authzen:evaluate`.

The key is certified, and the PEP bound to its application, with iya-sts's `issue-pep-credential`. `keyThumbprint()` lets the host library refuse a configuration where the PEP's key is one of its own. `reloadKey()` reads a rotated key at once; otherwise the file is checked every 30 s.

### Signatures it makes and verifies

The PEP signs its self-assertion and its DPoP proofs with ES256 or RS256, by the kind of key. It has no post-quantum algorithm: an ML-DSA or composite key is refused as a configuration error.

It verifies no signature itself. The service answers it over TLS, whose server certificate is checked, and it treats its access token as opaque. The host library verifies the signal stream before it calls the PEP. So the realm may sign its tokens in any algorithm, post-quantum ones included, without a change here.

## Configuration

`fromJson(section, defaultPdpUrl, defaultApplication)` reads a library's `pep` section; `pepConfig()` builds the same object in code. The members, defaults and checks match the Rust package's. An unknown member is refused, and so is a value of the wrong type.

| Member | Default | What it is, and what is refused |
|---|---|---|
| `name` | required | The PEP's name: its service account's username, and the self-assertion's `iss` and `sub`. 1 to 128 characters of `[A-Za-z0-9._-]`. |
| `mode` | `local` | `local` or `central`. |
| `assertionKey` | required | The path of the PEP's private key, PEM: EC P-256, or RSA of 2048 bits or more. |
| `clientId` | `sts-remote-pep` | The client the self-assertion is presented through. Not empty. |
| `pdpUrl` | the host's | The service, with `/realm/<id>` for a realm. An `http` or `https` URL with a host and no query or fragment; a bare `?` or `#` is refused too. |
| `application` | the host's | The application the PEP is bound to. Not empty. |
| `pollIntervalMs` | `15000` | `local` without a signal stream: how often the policy is pulled. 1000 to 86400000. |
| `fallbackPollMs` | `300000` | `local` with a signal stream: the pull in case an event is lost. 1000 to 86400000. |
| `heartbeatIntervalMs` | `30000` | How often the PEP reports to the service. 1000 to 86400000. |
| `decisionRecords` | `true` | Send each local decision's record to the service's audit log. |
| `permitCacheMs` | `0` (off) | `central` only: how long a Permit is reused. At most 60000; refused in `local` mode. |
| `permitCacheMaxEntries` | `10000` | `central` only: the most Permits the cache keeps. Past it, the least recently used goes. 1 to 1000000. |
| `signals` | `false` | The host library hands over `pep-policies-changed` events (`onPolicyEvent`). |
| `supportedObligations` | `[]` | The obligation types the host discharges, sent as `context.supported_obligations`. Strings. |
| `tlsCa` | `""` | PEM trust anchors for the service's TLS, added to the system's. |
| `timeoutMs` | `10000` | The deadline for a whole request to the service, not an idle timeout. 100 to 86400000. |

A legal `0` stays `0`. A configuration that fails these checks is a `PepError` with code `config`, thrown by `fromJson`, `validate` and `create`.

## Tests

```sh
docker build --target test .
```

Do not run the suite on the host. The image is `node:26.13.1-alpine`, and CI runs the same suite in `node:24.22.1-alpine` too. The package needs Node.js 24.22.1 or later (`engines`: `>=24.22.1`), the release that fixes HTTP2Shell (CVE-2026-111497) and the same floor as the libraries that depend on it. This is a server library; it does not run in a browser.

What the suite holds, against stub services in process (no network beyond loopback):

- **`corpus`**: the engine gives the reference answer, decision, obligations and advice, on every one of the 449 OASIS conformance cases in `src/test/resources/corpus/` (none skipped). The test computes the corpus digest as the generator does and compares it with the manifest and the pinned version and digest, so a changed or missing case file fails.
- **`enforcement`**: every row of the corpus's `enforcement.json` (XACML section 7.2) is enforced deny-biased, and only a processing or syntax error is a fault.
- **`authzen cases`**: the shared AuthZEN table (`src/test/resources/authzen/`), section by section: every catalogue, request and obligation case passes, counted against the section's total, and a malformed case fails rather than being passed over. The step-up shape, the request the container builds, and a pulled catalogue with its fine-grained authorization facts.
- **`xsd-regex`**: patterns are anchored; `\d`, `\w` and `\s` are Unicode, as in Rust; class subtraction, backreferences and lookaround are refused (Indeterminate); a pathological pattern matches in linear time.
- **`config`**: defaults, unknown members, and every refused value, including a `pdpUrl` with an empty query or fragment.
- **`engine`**: designators found through references, conditions, variables and obligations; compile errors; a missing must-be-present attribute; nesting bounds.
- **`local`**: nothing is permitted before the first pull; decisions in process and their records; claims through the catalogue; the PIP; conditional pulls; the signal nudge, polling and the stale heartbeat; a set that does not compile keeps the one held; the status.
- **`policy revisions`**: an older set refused and the held set kept; an equal revision under a new token installed; a newer one installed; a 304's `Policy-Revision` raising and never lowering; each document's highest revision kept; a server with no revisions as before; the heartbeat's `policyRevision`; a 503 with `Retry-After`; and the concurrency cases: two pulls in flight answered N and N - 1 and released out of order, barrier-started `pullNow()` calls over 60 rounds, and pulls racing decides over 64 out-of-order revisions.
- **`central`**: the DPoP-bound self-assertion per audience with its nonce retries, the evaluation, registration and heartbeat, key rotation, and the Permit cache dropped by a failure.
- **`faults`**: a dripping server is cut off at `timeoutMs` and is `Unavailable`; a fault while mapping an evaluation is never a Deny, and a refusal still is.
- **`lifecycle`**: a `stop` during `start`, concurrent starts, and a start after a stop run exactly one loop.
- **`tls`**: `tlsCa` takes one or more real trust anchors, and what is not a certificate is refused before anything is dialled.

## License

MIT, in `LICENSE`. `src/test/resources/corpus/oasis/` is Apache-2.0 (`LICENSES/Apache-2.0.txt`). `src/test/resources/corpus/PROVENANCE.md` says why.

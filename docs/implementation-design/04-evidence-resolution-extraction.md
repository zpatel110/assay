# LLD-05 — Evidence Resolution and Extraction

> **Status:** Accepted
> **Packet:** LLD-05
> **Required acceptance:** Accepted by Zahid Patel on 2026-11-25 after the independent review recorded below.
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-05 review r1 and r2, grok-4.7-xhigh, 2026-11-15 (r1 findings applied; r2 findings applied after the second review; no third review)
> **Supersedes:** None
> **Change impact reviewed through:** R1-01–R1-63, 2026-11-25

## 1. Control and consumers

Controls: AD §§5.3, 6.2, 6.8, 6.9, 7.3, 7.7, 7.16, 9.6; TD-06–TD-08, TD-11, TD-19, TD-36, TD-39, TD-41–TD-44; SA FR-B2–B7, FR-C1, FR-F5, FR-G4, NFR-2, NFR-7; LLD-01 §§4.3, 6.3; LLD-02 §§4, 5, 8. Consumers: R1-15, R1-17–R1-20, R1-29–R1-34, R1-37, R1-40, R1-52–R1-54, R1-57–R1-60; R3-03–R3-04, R3-08.

Depends on LLD-01 protocols and LLD-02 source/evidence models. LLD-06 owns criterion-versus-assessment attribution after resolver/extractor results.

## 2. Scope and non-goals

In scope: normalized references/source patterns, matching before fetch, resolver/extractor/context contracts, limits, mutable snapshots, drift, redaction, provenance retention, producer trust, and secure error shapes.

Non-goals: criterion decision logic, judge rendering, custom runner execution, persistence DDL, Action artifact upload.

## 3. Ownership

```text
src/assay/resolvers/{models,normalize,match,file,https,git,gh_artifact,context}.py
src/assay/extractors/{models,json_yaml,junit,sarif,csv,text,otlp}.py
src/assay/intake/{evidence,snapshot,shared_fetch,redaction,provenance}.py
```

Resolvers return bounded streams/metadata; extractors never fetch. Credentials, `resolvers.https.allow_hosts` and the credential map are injected by resolver construction and absent from request/result models. The §11 safe-error registry lives in `resolvers/models.py`.

## 4. Contracts

```python
class EvidenceRef(BaseModel):
    original: str
    normalized: str
    scheme: Literal["file","https","git","gh-artifact"]

EVIDENCE_RESOLVE_TIMEOUT_MS: Final = 60_000   # packet constant (60 s); no config key

class EvidenceResolveRequest(BaseModel):
    ref: EvidenceRef
    source: SourceDecl | None
    declared_hosts: tuple[str, ...]      # §6 host keys of every https source the DoD declares
    workspace_root: Path
    max_bytes: int = Field(ge=1)         # <= EvidencePolicy.max_bytes
    timeout_ms: int = Field(default=EVIDENCE_RESOLVE_TIMEOUT_MS, ge=1)  # total deadline (§6)
    workspace_mode: Literal["persistent","ephemeral"]

@dataclass(frozen=True, slots=True)
class ResolvedEvidence:
    stream: BinaryIO
    size: int | None
    media_type: str
    producer: ArtifactProducer
    produced_at: UtcTimestamp | None     # resolver-attested only; None when not attested
    effective_url: str | None

class ExtractRequest(BaseModel):
    media_type: str
    content: bytes                       # len <= EvidencePolicy.max_bytes
    max_output_bytes: int = Field(ge=1)  # <= EvidencePolicy.max_bytes

class ExtractResult(BaseModel):
    value: ExtractedValue | None
    output_bytes: int
    truncated: bool = False
    error: "EvidenceContentError | None" = None

class ContextRequest(BaseModel):
    name: str
    binding: ContextBinding
    timeout_ms: int = Field(ge=1)        # == binding.timeout in milliseconds
    extracted: FrozenMapping[EvidenceName, ExtractedValue]
    resolved_context: FrozenMapping[str, ExtractedValue]
    static_values: FrozenMapping[str, ExtractedValue]

class ContextResult(BaseModel):
    value: ExtractedValue
    resolver: str
    effective_source: str
    response_sha256: Sha256Hex           # §10: SHA-256 of JCS(value)

class EvidenceContentError(BaseModel):
    code: Literal[
        "source_missing","evidence_too_large","malformed_archive",
        "malformed_json","malformed_yaml","malformed_xml","malformed_sarif",
        "malformed_csv","malformed_otlp","invalid_utf8","unsupported_media_type",
    ]
    size: int | None = Field(default=None, ge=0)   # value written to EvidenceItem.size
    def to_safe_error(self) -> SafeError: ...

class EvidencePolicy(BaseModel):
    undeclared: Literal["accept","reject"]          # evidence.undeclared
    max_bytes: int = Field(ge=1)                    # evidence.max_extract_bytes
    max_snapshot_bytes: int = Field(ge=1)           # evidence.max_snapshot_bytes
    provenance_max_bytes: int = Field(ge=1)         # provenance.max_bytes
    inline_max_bytes: int = Field(ge=0)             # store.inline_max_bytes
    redaction_patterns: tuple[str, ...]             # effective redaction.patterns
    workspace_mode: Literal["persistent","ephemeral"]
    @classmethod
    def from_config(cls, config: AssayConfig) -> "EvidencePolicy": ...

class IntakeEvidenceResult(BaseModel):
    item: EvidenceItem | None = None
    refusal: SafeError | None = None

class ReadbackResolveRequest(BaseModel):
    verdict_id: Ulid
    signal_id: Ulid
    submissions: tuple[EvidenceSubmission, ...]
    declarations: dict[str, ReadbackSourceDecl]
    workspace_root: Path
    policy: EvidencePolicy

class ReadbackResolveResult(BaseModel):
    manifest: ReadbackEvidenceManifest | None = None
    extracted: FrozenMapping[EvidenceName, ExtractedValue] = Field(default_factory=dict)
    dependency_fault: SafeError | None = None

class SharedFetchKey(BaseModel):
    source_identity: Sha256Hex
    kind: Literal["immutable","mutable_snapshot"]
    material_token: Sha256Hex

class OwnedContent(Protocol):
    size: int
    def open(self) -> ContextManager[BinaryIO]: ...
    def zeroize_and_close(self) -> None: ...

class SharedFetchEntry:
    key: SharedFetchKey
    status: Literal["resolved","content_failure"]
    raw_sha256: Sha256Hex | None
    size: int | None
    media_type: str
    producer: ArtifactProducer | None
    produced_at: UtcTimestamp | None
    produced_at_source: Literal["resolver","worker"] | None
    immutable_content: OwnedContent | None
    mutable_snapshot: ExtractedValue | None
    snapshot_sha256: Sha256Hex | None
    content_error: EvidenceContentError | None

class SharedFetch:
    def get(self, key: SharedFetchKey) -> SharedFetchEntry | None: ...
    def get_or_load(
        self,
        key: SharedFetchKey,
        loader: Callable[[], SharedFetchEntry],
    ) -> SharedFetchEntry: ...
    def close(self) -> None: ...
    @property
    def closed(self) -> bool: ...
```

Resolver streams are context managers owned by the caller and read exactly once through `hash_and_buffer`. A resolver may report size, but the caller enforces `max_bytes` while streaming.

`EvidenceResolveRequest.timeout_ms` defaults to `EVIDENCE_RESOLVE_TIMEOUT_MS`, 60000 ms. That value is a packet constant: no AD §7.16 or LLD-02 §8 configuration key sets it, and it is not the `ContextBinding.timeout` default (`5s`). The `git`, `https` and `gh-artifact` resolvers enforce it under §6. Context bindings keep their own `ContextRequest.timeout_ms` (§10).

Every extracted, snapshot, context and readback value is LLD-02 `ExtractedValue`: non-integer numbers are the tagged `DecimalLexeme` node, integers lie in `-(2^53-1)..(2^53-1)`, and floats never occur. Persisted snapshots and readback values serialize the tagged node and are reconstructed through its discriminator, never by guessing from strings. Caller context (`AssessRequest.context`, LLD-02 `JsonValue`) is a subset of `ExtractedValue` and is used unchanged.

`EvidencePolicy` is built only by `from_config` from the resolved `AssayConfig`; no public request carries it. Composition sets `max_bytes` to `evidence.max_extract_bytes`, and validation rejects any `EvidencePolicy.max_bytes`, `EvidenceResolveRequest.max_bytes` or `ExtractRequest.max_output_bytes` above that configured value, so a caller or plugin can lower the cap but never raise it. `redaction_patterns` is the effective LLD-02 §8 list.

`ResolvedEvidence.produced_at` is set only when the resolver itself attests the time (§6); intake validates it through LLD-02 `UtcTimestamp` (aware, zero offset, serialized with `Z`), and a naive or non-zero-offset value is a resolver contract defect that is never stored. Intake, not the resolver, assigns `produced_at_source` (§7 step 3).

Resolvers report acquisition and dependency faults by raising LLD-01 `DependencyFailure("dependency_failure")` with `context.cause` set to a §11 registry code, plus `scheme` and `resolver`. Intake, assessment and readback classify by that cause and by declared/undeclared status (§11); a resolver never classifies its own fault. Any other exception becomes `plugin_failure` under LLD-01 §6.3.

`SharedFetch` is a request-scoped, non-recorded resource owned by exactly one standalone assessment or one `submit --assess` flow. It is constructed at orchestration ingress, passed explicitly to intake and every LLD-06 stage request, and closed in the ingress `finally` block after all stage workers join. It is never stored in an event/model dump, retained on `Assessor`, installed in a module/global registry, or reused by another assessment.

Key construction is exact:

```python
source_identity = sha256(
    b"ASSAY-SHARED-SOURCE-V1\x00" +
    JCS({
        "resolver": resolver_name,
        "resolver_version": resolver_version,
        "scheme": normalized_ref.scheme,
        "declaration": source_decl_or_null,
        "undeclared_policy": effective_undeclared_policy_or_null,
        "workspace_mode": workspace_mode,
    })
).hexdigest()

immutable_token = sha256(
    b"ASSAY-SHARED-IMMUTABLE-V1\x00" +
    normalized_ref.encode("utf-8") + b"\x00" + bytes.fromhex(expected_sha256)
).hexdigest()

snapshot_token = sha256(
    b"ASSAY-SHARED-SNAPSHOT-V1\x00" +
    bytes.fromhex(manifest_hash) + b"\x00" +
    evidence_name.encode("utf-8") + b"\x00" +
    bytes.fromhex(snapshot_or_failure_sha256)
).hexdigest()
```

An inline item has no source and no file; it has `ref=null`, since exactly one of `ref`/`inline` is set (LLD-02). Its byte preimage is `inline_bytes = JCS(stored inline value)` encoded as UTF-8 under LLD-02's canonical-hash rules (json mode, declared nulls kept, floats rejected), where the stored inline value is the submitted `JsonValue` after §9 redaction. `EvidenceItem.sha256 = sha256(inline_bytes)` and `EvidenceItem.size = len(inline_bytes)`; `inline_bytes` above `inline_max_bytes`, before or after redaction, refuses intake as a request violation. The cached `immutable_content` is exactly `inline_bytes`, extraction follows the item's media type over those bytes, and the immutable token uses canonical locator `inline:<EvidenceItem.sha256>` in place of `normalized_ref`. Gate 0 recomputes the hash over the same preimage of the stored value. For a successful mutable item, `snapshot_or_failure_sha256` is SHA-256 of the redacted snapshot's no-float JCS; for a persisted mutable content failure with no snapshot, it is SHA-256 of JCS for the exact failed `EvidenceItem`. The source declaration is its alias-mode JSON including nulls; `undeclared_policy` is null for a declared source and the exact effective `accept|reject` value otherwise. This key prevents aliasing across resolver behavior, source policy, immutable references/hashes, mutable outcome snapshots, or their deterministic failed forms.

`OwnedContent` is either a bounded mutable `bytearray` or a private `0600` spool file opened by descriptor and unlinked on close; it exposes repeatable read-only streams and never a persistent path. A resolved immutable entry requires content, complete raw hash/size/producer metadata, and null snapshot/error. A resolved mutable entry requires snapshot/snapshot hash and null immutable content; its raw identity metadata mirrors the persisted item. A `content_failure` entry contains the exact deterministic source/content `EvidenceContentError` and whatever hash/size/producer fields LLD-02 permits, with no usable content/snapshot. Model/request/authorization errors and retryable resolver/TLS/DNS/auth/timeout/service failures are never cached; the loader raises their typed error and the key is removed. An HTTP `3xx` is never a `resolved` or `content_failure` entry: its body is not hashed or retained, a declared-source redirect raises its dependency fault (never cached), and an undeclared-source redirect yields the persisted mismatch item (§7), which assessment reads from the manifest and never fetches.

`get_or_load` is single-flight per key. Under a lock, the first caller installs an in-flight future and executes the loader outside the lock; concurrent callers await that same future and receive the same entry object. A waiter cancellation does not cancel the leader while another waiter exists. Loader success or deterministic `content_failure` is cached for this request; a raised usage/dependency/runtime fault removes the future so a later explicit retry may call the resolver. Different keys may load concurrently. `close()` atomically rejects new gets, requires orchestration to have joined in-flight work, overwrites every in-memory bytearray where practical, closes/unlinks every spool, drops snapshot/error references, and is idempotent. Access after close is `shared_fetch_closed`.

```python
def resolve_readback(request: ReadbackResolveRequest) -> ReadbackResolveResult: ...
```

`resolve_readback` applies the same URI normalization, source matching, streaming SHA-256, limits, producer capture, extraction, redaction, and safe-error rules as ordinary intake, but returns only LLD-02 `ReadbackEvidenceItem` records. The service ignores any caller state and sets `committed`. Every submitted name must have a declaration; missing declaration/name duplication/request-shape faults append nothing. Source/content faults are retained in the manifest for deterministic mismatch evaluation; resolver infrastructure/auth/timeout faults return null manifest, empty extracted values, and non-null `dependency_fault`, and append nothing. Every readback source is declared, so a `3xx` is `source_redirect` in `dependency_fault`. Each item's `produced_at` is the resolver-attested time with `produced_at_source="resolver"`; when the resolver cannot attest one, `resolve_readback` sets the submission's `produced_at` with `produced_at_source="host"`, and both are null when the submission has none. Success requires non-null manifest/null dependency fault; it sorts items by UTF-8 name and sets `manifest_hash = sha256(b"ASSAY-READBACK-MANIFEST-V1\x00" || JCS(manifest without manifest_hash))` exactly as LLD-02 §5 defines, never a bare JCS body. It returns extracted values from the recorded items. LLD-04 persists that manifest and rejects a stored manifest whose hash does not recompute. Assertion evaluation consumes this result, never transient resolver objects or a second fetch.

## 5. Reference normalization and matching

Normalize once, before matching. A reference that cannot be normalized is not fetched and is recorded in LLD-02's mismatch form (`fetch_state=not_fetched`, `source_match=mismatch`, null hash/size/producer/fetch/extract errors), whether declared or undeclared; no resolver is called. That covers Unicode `Cc` controls, invalid UTF-8, userinfo, an empty scheme, a backslash in a URI path, an encoded `/`, `\` or NUL, and a second percent-encoding that would change path structure.

- scheme/host lower-case; IDNA host to ASCII; remove HTTPS port 443; preserve non-default port; an IPv6 literal stays bracketed;
- percent-decode path once; remove dot segments;
- query: retain order and duplicate keys;
- fragment: kept on `EvidenceRef.normalized` for matching only; no resolver ever sends it;
- `file`: the accepted forms are a relative path, an absolute path, and a `file:` URI with an empty authority (`file:///…`). A `file:` URI with any host, including `localhost`, fails containment. Every form becomes an absolute path with dot segments removed lexically; a lexical path outside `workspace_root.resolve(strict=True)` fails containment, and otherwise its workspace-relative POSIX form is matched. A matching path is then resolved with `Path.resolve(strict=True)`, following symlinks: a missing path is first-fetch `source_missing`, and a resolved path that is outside the workspace or no longer matches the pattern fails containment. Containment failure, for relative and absolute paths alike, uses the mismatch form and nothing is opened;
- `git`: canonical `git:<GitObjectId>:<repo-relative-posix-path>`; the object id is validated by LLD-02 before resolver invocation;
- `gh-artifact`: canonical `gh-artifact:<owner>/<repo>:<decimal-run-id>:<artifact-name>`.

Source patterns undergo the same normalization except wildcard tokens are protected. Scheme, host and port are literal in a pattern. `*` matches zero or more characters inside one path segment; `**` matches zero or more complete segments; neither matches scheme/host/query separators. Matching is full-string, case-sensitive outside scheme/host. Query: when the pattern has one, the ordered decoded key/value pairs must match, with `*` matching only within one key or value; when it has none, a reference with a query does not match (`https://host/a?x=1` does not match pattern `https://host/a`). Fragment: compared exactly only when the pattern has one; otherwise it is omitted from comparison and not rejected (`https://host/a#f` matches `https://host/a`). A non-matching reference is `source_mismatch` in the mismatch form above, fails Gate 0 as that item, and the resolver is not called.

## 6. Resolver security

### Deadline

`EvidenceResolveRequest.timeout_ms` is one total deadline for a whole `git`, `https` or `gh-artifact` resolve call. Its default is the packet constant `EVIDENCE_RESOLVE_TIMEOUT_MS` (60000 ms, §4). For `https` it covers DNS, connect, TLS and the decoded body. For `gh-artifact` it covers the metadata requests, the ruleset and branch reads, the download API request and any followed download redirect. For `git` it bounds both subprocesses together (the blob read and the commit read). Expiry of this deadline is `source_timeout`. Context bindings do not use it; they keep their own timeout (§10).

### File

Open the already-resolved path with `O_RDONLY|O_NOFOLLOW` where available; compare `fstat` to pre-open stat to detect swap; require regular file. Workspace containment is evaluated after symlink resolution. No globbing.

### HTTPS

GET only; TLS verification on with hostname checking; environment proxy settings are ignored so the connected peer is the checked address; redirects are never followed. The single exception is the `gh-artifact` download redirect defined under GitHub artifact below.

**Host keys.** A request's host key is its §5-normalized host (IDNA, lower-case, IPv6 bracketed) when the port is 443, otherwise `host:port`. `resolvers.https.allow_hosts` entries and `resolvers.credentials` keys are LLD-02 §8 keys (IDNA, lower-case, host plus optional explicit port), compared as exact strings after removing an explicit `:443`. `example.com` and `example.com:8443` are distinct keys, and no key matches a subdomain, a parent domain or another port. `declared_hosts` holds the host keys of every `https` source the DoD declares.

**Address authorization.** Multicast, unspecified and reserved addresses are never authorized. A loopback, link-local or private address, classified after unwrapping IPv4-mapped IPv6, is authorized only by one of two things. The first is a declared source whose host is that exact address literal. The second is a declared source whose host key equals the request's host key, and then only through the resolve-check-pin sequence below. An owner-written context host is authorized the same way (§10). Undeclared references additionally require the request host key in `allow_hosts`. An undeclared reference that fails either control is a host-control rejection (`not_fetched/undeclared`, §7 step 2) and no connection is opened. A declared source that fails is `source_private_address`, a dependency fault.

**Resolve, check, pin.** For each request attempt, resolve all A and AAAA records once. Every returned address must be authorized, or the attempt fails before any connection. Connect only to one of those checked addresses. Use the normalized hostname for SNI, certificate verification and the `Host` header, and confirm that the socket's peer address equals the chosen checked address. The request line, headers and any `Authorization` are sent only after that peer is accepted and the TLS handshake completes. Nothing re-resolves within an attempt; a retry repeats the whole sequence. An IP-literal host skips DNS and is checked the same way.

**Responses.** `200` supplies the body. `Content-Encoding` is decoded while streaming; the size cap and SHA-256 apply to the decoded body. Apart from the one `gh-artifact` download redirect below, a `3xx` is never followed, whatever its `Location` says, including userinfo or a non-HTTPS scheme. Its body is discarded unread, never hashed or stored, and the resolver raises cause `source_redirect`. Intake and assessment then classify it by source (§7, §11): from a declared source it is a dependency fault, the owner's endpoint (AD §6.9); from an undeclared source the item fails `source_match=mismatch`; on a drift fetch it records `unknown`. `404`/`410` are `source_missing`; `401`/`403` are `source_auth`; `408`, `429`, `5xx` and transport, TLS or DNS errors are retryable `source_unavailable`; any other status is non-retryable `source_unavailable`; expiry of the `timeout_ms` deadline (§6 Deadline) is `source_timeout`.

**Attested time.** A `Last-Modified` header that parses as an RFC 9110 HTTP-date is converted to a UTC `UtcTimestamp` and returned as `produced_at`. A missing or unparsable header returns `None`, so intake keeps the worker's time with `produced_at_source="worker"`.

**Credentials.** `resolvers.credentials` maps a host key to an environment variable name. `Authorization` is sent only when the request's host key exactly equals a configured key, and only to the accepted peer. A configured variable that is unset when needed is `credential_missing`. Error/log text strips URL query, headers, and credential values.

### Git

Every invocation is local `git -C <EvidenceResolveRequest.workspace_root>` with fixed executable arguments, no shell and a clean environment. The repository is the one Git finds from `workspace_root`. No configuration key names a repository root. Require the exact 40-lowercase-hex `GitObjectId`. The resolver makes two reads of the same object id, in order:

1. `git -C <workspace_root> cat-file blob <GitObjectId>:<path>` streams the blob. A missing object or path is first-fetch `source_missing`. Any other failure is non-retryable `source_unavailable`.
2. `git -C <workspace_root> cat-file commit <GitObjectId>` reads the raw commit object. This read, not the blob read, supplies the time. The header block ends at the first empty line and must contain exactly one `committer` line. That line's last two space-separated fields are the epoch seconds and the `±HHMM` offset. `produced_at` is those epoch seconds converted to a UTC `UtcTimestamp`; the offset does not change the instant. The `author` line is never used.

`produced_at` is therefore that commit's committer time, attested by the resolver, and intake records it with `produced_at_source="resolver"` (§7 step 3). If the blob is readable but the committer time is not, the fault is non-retryable `source_unavailable`. That covers a failed commit read, an object id that is not a commit, and a missing, repeated or unparsable `committer` line. The resolver never returns `produced_at=None`, and intake never falls back to the worker's time for `git`. Both subprocesses are killed when the `EvidenceResolveRequest.timeout_ms` deadline expires (`source_timeout`). The producer includes the object id. Immutable.

### GitHub artifact

The R1 API host is `api.github.com`, because no configuration key selects another; its token comes from the `resolvers.credentials` entry for exactly that host key. The metadata URL and the artifact download API URL are both built on that host, and both requests go only to it; a URL taken from a response body that names another host is not used. The token is sent only to `api.github.com`. Each request uses the HTTPS resolve-check-pin and response rules above, under the one §6 deadline.

Fetch metadata before bytes: the artifact, then its producing workflow run. Verify repository/run/name, record the producing workflow, compare the workflow pin, derive `ruleset_sourced` (Ruleset source below), and check that the artifact has not expired. An artifact already expired at the first fetch is first-fetch `source_missing`; after an earlier successful fetch it is a dependency fault (§7). The artifact's creation time, as a UTC `UtcTimestamp`, is the resolver-attested `produced_at`.

**Producing workflow.** The resolver reads these two fields from the run metadata:

- `workflow_sha` is the run's `head_sha`, recorded only when it is an LLD-02 `GitObjectId`. When `head_sha` is not a `GitObjectId`, the resolver records no producer, makes no byte request and raises non-retryable `source_unavailable`. This check comes before the pin comparison.
- `workflow_ref` is `{owner}/{repo}/{workflow path}@{full ref}` for the producing workflow. `{workflow path}` is the repository-relative path of the workflow file, and `{full ref}` begins with `refs/`. The resolver splits the run's `path` on its last `@`. The part before the `@` is the workflow path, after removing an `{owner}/{repo}/` prefix when one is present. The repository is that prefix when present, otherwise the run's `repository.full_name`. The part after the `@` is the full ref only when it begins with `refs/`. When the run metadata states no full ref, the resolver does not build one from `head_branch`, `event` or `referenced_workflows`, and `workflow_ref` is null.

**Workflow pin.** A declaration's `workflow` value is split on its last `@` into a pin path and a pin ref. The pin matches only when all of these hold:

- the recorded `workflow_ref` is non-null;
- the pin path equals its `{workflow path}`;
- the pin ref equals its `{full ref}`, equals `workflow_sha`, or is the short name of that same full ref, meaning the full ref is `refs/heads/<pin ref>` or `refs/tags/<pin ref>`.

Every comparison is exact, case-sensitive string equality. A pin with no `@`, or with an empty path or ref, does not match. The pin is never compared with `referenced_workflows`, `head_branch` or any other run field. A pin that does not match is `source_mismatch`. The item takes the mismatch form (`fetch_state=not_fetched`, null producer, hash, size and errors), and no byte request is made.

**Ruleset source (AD §7.3, §9.6, TD-39).** For every `gh-artifact` producer `ruleset_sourced` is a `bool`, never null. It is `true` in exactly two cases:

1. **Repository-ruleset required workflow.** The ruleset read below shows the producing workflow required.
2. **Protected-branch `workflow_run` fallback.** The run's `event` is `workflow_run`, and the recorded `{full ref}` is a protected branch, not a pull-request head: it begins with `refs/heads/`, it is not under `refs/pull/`, and the branch read below reports the branch protected.

Outside those two cases the field is `false` whatever the event, including `pull_request`, `push`, `workflow_dispatch`, `pull_request_target`, `schedule` and every other event. No event value makes it `true` by itself. The resolver never sets it from `referenced_workflows`, from `event != "pull_request"` or from `event == "dynamic"`. A null `workflow_ref` gives `false`, because neither case can be shown without a workflow path and full ref.

**Ruleset read.** After the pin check and before any byte request, the resolver reads the rulesets of the artifact's repository `{owner}/{repo}` on `api.github.com`. It uses the same host, token, resolve-check-pin and response rules as the metadata requests, under the same §6 deadline. The read is not a new trust boundary: it goes to the same host with the same credential, and a URL from a response body is never followed. It lists `GET /repos/{owner}/{repo}/rulesets?includes_parents=true` page by page, with page URLs the resolver builds itself, then reads each listed ruleset with `GET /repos/{owner}/{repo}/rulesets/{ruleset_id}`. Each response body is bounded by `evidence.max_extract_bytes` and parsed under §8's JSON rules. The producing workflow is required only when a ruleset whose `enforcement` is `active` has a rule of type `workflows` with an entry that meets all of these:

- its `path` equals the recorded `{workflow path}`;
- its `repository_id` is the id of the recorded workflow repository, which is the run's `repository.id` when the workflow repository is the run's repository, and otherwise comes from `GET /repos/{workflow owner}/{workflow repo}` on the same host;
- it names a `ref`, and that `ref` equals the recorded `{full ref}` or is its short name under the pin rule above.

A recorded `{full ref}` under `refs/pull/` never matches. Any status other than `200`, a `3xx` (not followed), a missing credential, an over-limit or unparsable body, or an entry that lacks a matching field means the read cannot show the workflow required. That gives `false` unless the `workflow_run` fallback applies. It is not a resolver fault, it raises no cause, and it is never cached. Expiry of the §6 deadline during the read is still `source_timeout` for the whole call.

**Branch read.** For the fallback, the resolver reads `GET /repos/{workflow owner}/{workflow repo}/branches/{branch}`, with the branch name percent-encoded, under the same rules. The branch is protected only when that `200` body has `protected` equal to `true`. Any other result gives `false` for the fallback, with the same no-fault treatment as the ruleset read. The resolver may skip the second check once one case holds.

**Artifact bytes.** The zip archive is not the evidence. The download redirect rules below govern how the zip is downloaded. Its body is capped at `max_bytes` while it streams into a private spool under §4's `OwnedContent` rules. It is never hashed as evidence, recorded or cached, and it is closed and unlinked when the resolve call ends. The resolver reads the zip's central directory and selects the evidence entry:

- when the archive has exactly one entry, that entry;
- when it has several, the entry whose name equals the artifact name, by exact case-sensitive string equality.

The evidence bytes are that entry's decompressed bytes. `ResolvedEvidence.stream` yields them, and `EvidenceItem.sha256`, `EvidenceItem.size` and extractor input use only those bytes. `ResolvedEvidence.size` is null, because the zip header's uncompressed size is not trusted, and the caller enforces `max_bytes` on the decompressed stream. An entry that decompresses beyond the cap is `evidence_too_large`, whatever its header states.

Any other archive shape is a content fault with cause `malformed_archive`, never a successful fetch of the zip. That covers:

- a body that is not a readable zip archive, or an archive with no entries;
- several entries with none, or more than one, named exactly the artifact name;
- a selected entry that is a directory;
- any entry whose name is an absolute path (a leading `/` or `\`, or a drive prefix such as `C:`) or has a `..` segment when split on `/` and `\`;
- any entry that is a symlink, a hardlink, or another file type that is neither regular nor a directory, as its external attributes or extra fields state;
- a selected entry that is encrypted, uses a compression method other than stored or deflate, or fails its CRC-32 check.

Every check except CRC-32 runs on the central directory before any entry byte is streamed. A CRC-32 failure shows at the end of the entry stream: the stream read raises the fault and intake discards the partial hash. A `malformed_archive` item uses the `fetch_error` form (§7 step 3, §11), with null `sha256` and `size` because no evidence byte sequence exists. The zip's own hash and size are never recorded.

**Download redirect.** The artifact download API call on `api.github.com` may answer with a `3xx`, and the resolver follows exactly that one redirect:

- The `Location` must be an absolute `https` URL that normalizes under §5. Any other `Location`, including one with userinfo or another scheme, is `source_redirect` and is not followed.
- The `3xx` body is discarded unread and never hashed or stored.
- The follow-up is a GET sent without an `Authorization` header and without the GitHub token, whatever `resolvers.credentials` holds for the `Location` host key. No fragment is sent.
- The follow-up uses the §6 HTTPS rules: TLS verification, ignored proxies, resolve-check-pin, address checks, response statuses, and the decoded-byte `max_bytes` cap. `resolvers.https.allow_hosts` is not used for this hop. Multicast, unspecified and reserved addresses are never authorized. A loopback, link-local or private address, classified after unwrapping IPv4-mapped IPv6, is authorized by one of two things. The first is a declared source whose host is that exact address literal. The second is a declared source whose host key equals the `Location` host key (`declared_hosts`), and then only through resolve-check-pin. An address that fails that predicate is `source_private_address`, and no connection is opened.
- A `3xx` from the follow-up is `source_redirect` and is not followed. A `3xx` from the metadata request is `source_redirect` too.
- `effective_url` stays the download API URL on `api.github.com`. The `Location` value is never recorded, logged or used as a cache key.

Producer records run id, `workflow_ref` and `workflow_sha: GitObjectId` as defined under Producing workflow, and the `bool` `ruleset_sourced` defined under Ruleset source; no Git identifier is represented as `Sha256Hex`. In ephemeral mode, as AD §7.3 requires, every producer with `ruleset_sourced=false` sets `producer_unpinned=true` and applies LLD-09 §10's exact cap: if `compare_evidence_state(declared, "modeled") > 0`, effective state is `modeled`; otherwise it remains the declared state. This is not resolver failure.

All schemes reject content above `EvidenceResolveRequest.max_bytes` (at most `evidence.max_extract_bytes`) while streaming. The cap applies to decoded bytes, and exceeding it is `EvidenceContentError("evidence_too_large")`. Retained spans are streamed under `provenance.max_bytes` instead, and exceeding it refuses intake (§9).

## 7. Intake, snapshots, and drift

```python
def intake_evidence(
    submission: EvidenceSubmission,
    declaration: SourceDecl | None,
    declared_hosts: tuple[str, ...],
    policy: EvidencePolicy,
    shared_fetch: SharedFetch | None = None,
    *,
    consumed: bool = False,
) -> IntakeEvidenceResult: ...
```

Algorithm:

1. Normalize the reference and match the declared source (§5). A reference that cannot be normalized, or does not match, is not fetched and is recorded in LLD-02's mismatch form for Gate 0.
2. Undeclared item: under `evidence.undeclared: reject`, or when §6 host controls refuse the reference (an `https` host key outside `allow_hosts`, or an unauthorized address), return `not_fetched/undeclared` without connecting. An accepted undeclared item keeps the worker's state: `modeled`, `predicted` and `recommended` are recorded as submitted, and an omitted state is `modeled`. A worker-declared `computed` or `observed` is recorded as submitted and fetched normally. Gate 0 then fails it with `evidence_state`; intake neither drops the item nor refuses. `committed` cannot reach intake because `EvidenceSubmission.state` is LLD-02 `EvidenceState`.
3. Resolve once and stream the decoded bytes through SHA-256 and the bounded buffer/spool under `policy.max_bytes`. Raw bytes are never rewritten; redaction runs on parsed values (§9). Record resolver metadata. A successful declared fetch records `fetch_state=resolved, source_match=declared`; a successful policy-accepted undeclared fetch records `fetch_state=resolved, source_match=undeclared`. `source_match=mismatch` can never be resolved. A resolver-attested `produced_at` is recorded with `produced_at_source="resolver"`; otherwise the submission's `produced_at` is kept with `"worker"`, and both are null when neither exists. Faults follow §11. First-fetch `source_missing`, `evidence_too_large` and `malformed_archive` use the failed form with `fetch_error`. An undeclared `source_redirect` uses the mismatch form, with nothing hashed. A declared `source_redirect`, and every other dependency cause, refuses intake as LLD-01 `dependency_failure` with the LLD-05 code as `cause` and persists nothing.
4. Declared-source state comes from the declaration, except the ephemeral unpinned producer cap computed with LLD-02's exact rank. Undeclared state follows step 2.
5. If declared mutable, extract immediately from the fetched bytes with `max_output_bytes = policy.max_bytes`, redact the extracted value (§9), serialize it with JCS and enforce `max_snapshot_bytes`. Over the limit aborts intake with `snapshot_too_large`. The stored `snapshot` is that redacted `ExtractedValue`. A complete-byte parse/content error stores `fetch_state=failed`, full hash/size/producer metadata, `snapshot=null`, and the `extract_error` SafeError; intake succeeds.
6. If immutable evidence is consumed as structured/text content by a criterion, run its bounded extractor at intake solely to validate the first-fetched bytes. A content fault uses the same failed-item form as step 5. On success, persist no extracted value or bytes unless the item is inline (§4 inline preimage); assessment re-fetches/re-hashes and extracts, or reuses the explicit `SharedFetch` for `--assess`. Evidence used only for presence/hash is not parsed, and unknown media remains valid for those checks. A declared item is consumed when some criterion lists its name in `evidence` and that criterion's `assert` or `when` text references the name, or its compiled evidence alias, as a whole identifier. Outcome intake computes that name set once from the DoD and passes `consumed` per item. Validation uses the registered extractors (JSON and YAML in R1); media without one skips validation.
7. Build manifest and hash through LLD-02. Intake persists `source_drift="not_checked"` on every item. For `submit --assess`, only now construct final keys from the manifest hash and install the retained immutable bytes or mutable snapshots/content failures before invoking assessment; standalone submit passes no cache and releases temporary content after persistence.

Assessment:

- immutable: resolve/re-hash; a hash different from `EvidenceItem.sha256` is an `integrity` criterion failure; bytes feed extraction. A `gh-artifact` re-fetch of a resolved item that now gives `malformed_archive` is also an `integrity` failure, because no bytes with the recorded hash can be produced. An undeclared item that now answers `3xx` fails as `source_mismatch`; a declared `3xx` is `assessment_failed` with cause `source_redirect` (LLD-01 §4.3, LLD-06 §6). An inline item re-hashes its stored preimage;
- mutable: the intake snapshot feeds all gates and the judge, and is never replaced. For a `resolved` item only, Gate 0 fetches the current source solely for drift, streaming its decoded raw bytes through SHA-256 under `policy.max_bytes` without parsing. It compares that hash with `EvidenceItem.sha256`: equal → `false`, different → `true`. Any drift-fetch fault → `unknown`, including a redirect, timeout, dependency fault, `evidence_too_large` or a content error. Drift is recorded on LLD-02 `EvidenceUse.source_drift`, is never a failure by itself, and never blocks assessment. Failed or not-fetched mutable items stay `not_checked`;
- `submit --assess`: the operation-owned `SharedFetch` owns immutable bytes and mutable snapshots/content failures, so the pipeline performs no second fetch of any kind, including no drift fetch, and there is no snapshot gap. A resolved mutable item records `source_drift="false"`, because the assessment observes the single intake fetch whose hash is `EvidenceItem.sha256`. The persisted manifest remains identical to separate calls. Standalone assessment creates an empty cache and populates it on first stage fetch. No cache crosses an assessment boundary.

First-fetch `source_missing`, undeclared rejection or host-control refusal, source mismatch (including an undeclared redirect and a workflow-pin miss), oversized evidence, a `gh-artifact` archive outside the §6 shape (`malformed_archive`), invalid UTF-8, unsupported media needed by a criterion, and every malformed extractor code are outcome/content faults. They are represented by LLD-02's exact failed/not-fetched item forms and later become deterministic Gate-0 failures. Complete-byte content faults use `extract_error` and require full hash/size/producer metadata; acquisition or incomplete-stream faults use `fetch_error`, have no hash, and carry size only when resolver-attested. If an earlier assessment recorded a successful fetch, later missing/retention failure is a dependency fault. Intake refuses atomically, persisting no outcome or event, for: `snapshot_too_large`; retained-provenance over-limit; request/config violations; an intake dependency fault (`dependency_failure`, including a declared redirect); and inability to construct a complete manifest. The store query supplying fetch history is passed into LLD-06; resolvers do not reclassify it.

## 8. Extractors

Media matching strips parameters and lower-cases MIME type. Every extractor returns LLD-02 `ExtractedValue`.

Bounds come from configuration only. Input is at most `evidence.max_extract_bytes` (AD §7.16, default 10 MiB) of decoded content. `ExtractRequest.max_output_bytes` is at most that same value; intake and assessment pass exactly `evidence.max_extract_bytes`, and mutable snapshots are further bounded by `evidence.max_snapshot_bytes`. AD §7.16 has no row, column, cell, test-case or result count key, so none exists here: CSV rows, columns and cell bytes, JUnit cases and SARIF results are bounded by those byte caps alone. CSV `rows`, JUnit `cases` and SARIF `results` are emitted in document order, and the extractor stops before the first whole element that would make the output's JCS exceed `max_output_bytes`, setting `truncated=true`. Totals (`row_count`, `tests`, `failures`, `errors`, `skipped`) count the whole input. JSON, YAML and text output is bounded by the input cap, and for mutable items by the snapshot cap.

- JSON: UTF-8 only, duplicate object keys rejected, numbers parsed from lexical text and never through binary float. An integer literal (no fraction, no exponent) becomes `int` and must lie in `-(2^53-1)..(2^53-1)`, otherwise `malformed_json`. A number with a fraction or exponent becomes `DecimalLexeme` whose `text` is its exact plain-decimal form (`format(Decimal(lexeme), "f")`, negative zero written unsigned); text that is not valid LLD-02 `DecimalText` is `malformed_json`.
- YAML: one document through LLD-02's hardened YAML resolver table (aliases, merge keys, duplicate keys, tags, implicit timestamps and float spellings rejected; decimals as `DecimalLexeme`, integers as `int`); its rejections and out-of-domain integers are `malformed_yaml`.
- JUnit XML: require Expat >=2.4.1; reject DTD/entity declarations; output `{tests,failures,errors,skipped,time,cases[]}`. Counts are in-domain `int`s. `time` uses the same typed output: an integer lexeme becomes `int`, a decimal lexeme becomes `DecimalLexeme`, and an absent value is null. Any other `time` spelling or out-of-domain count is `malformed_xml`.
- SARIF: JSON rules above; output `{runs:[{tool,results:[{rule_id,level,message,locations}]}]}`.
- CSV: UTF-8, unique non-empty headers, cells as strings; output `{headers,rows,row_count,truncated}`.
- text: UTF-8 with replacement forbidden; output `{text,line_count}`.
- unknown: `value=null`, no content error; only presence/hash checks can use it.
- OTLP: retained provenance only (§9); never passed to criteria or the judge in R1.

Malformed parser input returns stable `EvidenceContentError` codes, never stack traces. Extractor output recursively rejects floats and out-of-domain integers.

## 9. Redaction and retained provenance

Redaction runs at intake before anything is stored (AD §7.16, NFR-7): before snapshot, inline and span storage, and before rendering to the judge. The pattern list is `EvidencePolicy.redaction_patterns`. Its default is exactly LLD-02 `BUILTIN_SECRET_PATTERNS`, and an explicit `redaction.patterns` list replaces that default rather than appending to it. There are no plugin redactors: LLD-01 §6.3's eight AD §8 entry-point groups contain no redactor group.

`redact(value: ExtractedValue, patterns) -> ExtractedValue` rewrites every `str` leaf, applying each pattern in list order as `re.sub(pattern, "[REDACTED]", leaf)`, so later patterns see earlier replacements. The replacement text is exactly the ten ASCII characters `[REDACTED]`. Object keys, `DecimalLexeme` text, integers, booleans and nulls are unchanged, and derived counts from the extractor (`line_count`, `row_count`) are not recomputed. The output is therefore a deterministic function of input and pattern list, which fixes every stored hash below.

Order is fixed: decoded bytes, then the raw SHA-256, then the media parse into `ExtractedValue` (syntax only; the parse is what locates values), then `redact`, then structural validation (the OTLP checks below), then JCS, then size check, then store. Raw bytes are never rewritten, and redaction never runs on bytes, so JSON stays parseable and structurally checkable.

Hashes: `EvidenceItem.sha256` is the raw source identity, which integrity and drift compare. The snapshot hash used by `SharedFetch` is SHA-256 of the redacted snapshot's JCS. Inline items use the §4 preimage of the redacted stored value. Retained provenance records only stored-content hashes (below), and raw secret spans are never stored to make any raw hash reproducible.

```python
def retain_provenance(
    request: ProvenanceInput,            # SubmitOutcomeRequest.provenance
    declaration: SourceDecl,             # reserved evidence name "provenance"
    declared_hosts: tuple[str, ...],
    policy: EvidencePolicy,
) -> OutcomeProvenance: ...
```

Under `task.provenance == retained` with non-null `spans_ref`, intake resolves `spans_ref` against the reserved `provenance` declaration exactly like declared evidence (§5–§7), whatever its mutability, streaming under `policy.provenance_max_bytes`. The trace id is `SubmitOutcomeRequest.provenance.trace_id`, copied to `OutcomeProvenance.trace_id`.

1. Mismatch or a reference that cannot be normalized: `error=source_mismatch`, nothing fetched, spans and hash fields null. First-fetch `source_missing`: `error=source_missing`. A dependency cause refuses intake as `dependency_failure`. Decoded bytes above `provenance.max_bytes` refuse intake with `snapshot_too_large`.
2. Parse as UTF-8 JSON under §8's JSON rules into `ExtractedValue`. Failure, including an out-of-domain integer, sets `error=malformed_otlp` with `spans`, `sha256`, `stored_sha256`, `size` and `span_count` null.
3. `redact` the parsed tree.
4. Validate the redacted tree: a top-level object whose `resourceSpans` is an array. Every span object under `resourceSpans[*].scopeSpans[*].spans[*]` must carry `traceId` equal, as lower-case hex, to the trace id when one is given. `span_count` is the number of those span objects.
5. Store the redacted tree as `OutcomeProvenance.spans`. `sha256 = stored_sha256 = sha256(JCS(spans))` over the UTF-8 JCS bytes of exactly the value serialized in the `outcome.submitted` event, and `size` is that byte length. A JCS size above `provenance.max_bytes` refuses intake with `snapshot_too_large`. A structural failure in step 4 still stores the redacted spans with their hash and size, sets `span_count=null` and `error=malformed_otlp`, and intake succeeds.

Content that is not OTLP JSON is thus recorded on `OutcomeProvenance.error` and fails Gate 0 through LLD-06; it never refuses intake. A trace id without valid stored spans is a Gate-0 content failure. The verifier recomputes SHA-256 over the stored spans in the outcome event and compares it with `sha256` (AD §6.8). `spans` holds `ExtractedValue`, so it cannot carry a float or an out-of-domain integer, and an OTLP `doubleValue` keeps its lexical text (§13 downstream note). Spans never enter normal extracted evidence or judge requests.

## 10. Context resolution

A binding is LLD-02 `ContextBinding` (resolver, parameters, `select`, `timeout`), and `ContextRequest.timeout_ms` carries its `timeout` in milliseconds. The resolver enforces it as one deadline over DNS, connect, TLS and the response body; expiry is `source_timeout`.

Interpolate direct evidence roots (`{crm_record.customer.tier}`), already-resolved context roots (`{context.account.region}`), and static values parsed from the URL template. Missing evidence paths are content dependencies and cause criterion failure without a network call. A list or map value cannot be interpolated and is handled like a missing path. Context dependencies are resolved in LLD-02's stable topological order.

Template rule: scheme, userinfo, host and port are literal text (LLD-02 §6). A placeholder in any of them, or any userinfo, is a template failure, which the `https` context resolver's registration validator rejects as LLD-02 `validation_failed`. Each placeholder lies inside exactly one path segment or one query value. A scalar renders as the `str` itself, a decimal `int`, `DecimalLexeme.text`, or `true`/`false`. The UTF-8 bytes are then percent-encoded, keeping only RFC 3986 unreserved characters, and a path segment that would become `.` or `..` has those dots encoded as `%2E`. Interpolated text therefore cannot add a segment, a query separator or a fragment, and cannot change the scheme, userinfo, host or port. The rendered URL is re-parsed, and a scheme, host or port different from the template's is a template failure at assessment (an assessment failure).

Host authorization: an owner-written context host, including S2's `policy.acme.internal`, is allowed because the owner configured it. It needs no `allow_hosts` entry and may resolve to a private address under §6's declared-name rule, still with resolve-check-pin. This path is distinct from undeclared evidence, which stays on `allow_hosts` and the private-address rule. Credentials, response statuses and the no-redirect rule follow §6 HTTPS; a `3xx` is `source_redirect`.

The response must be a `200` JSON body within `evidence.max_extract_bytes`, parsed under §8's JSON rules into `ExtractedValue`; JMESPath `select` is pure. `ContextResult.response_sha256` and `ContextValueRecord.response_sha256` are SHA-256 of the UTF-8 JCS bytes of `ContextValueRecord.value`, the selected value exactly as recorded. `static` uses the same preimage. A missing caller value is LLD-01 `context_value_missing` (usage). An endpoint fault is an assessment failure with its §6 cause: any non-`200` status (including `404`/`410` as `source_missing`), a redirect, a transport fault or deadline expiry. So is a parser failure (`malformed_json`).

### 10.1 Static guard dependency plan

Registration produces the exact LLD-02 `GuardDependencyPlan`; LLD-05 does not redefine it. Direct declared evidence identifiers are CEL roots, while context roots are `context.<name>`. Stage A performs, in order: integrity/fetch checks for `stage_a_evidence`; extraction; resolution of `stage_a_context_order`, passing prior context results into each request; then one guard evaluation with only those bindings plus static task/outcome values. No sentinel/null binding is inserted for Stage B. Content/integrity failure yields the criterion's Gate-0 failure and suppresses dependent context calls; service/dependency failure follows LLD-06. False performs no Stage-B I/O. True integrity-checks/extracts `stage_b_evidence`, resolves `stage_b_context_order`, then invokes Gate 1/2. Every stage uses the explicit operation-owned `SharedFetch`; its canonical source/material key and single-flight semantics make closure overlap and cross-criterion overlap read once without sharing across assessments.

## 11. Errors, observability, and tests

LLD-05 owns this closed safe-error registry for LLD-02 `SafeError`. `SafeError.message` equals the code's summary below exactly, and `retryable` is as shown; no free or caller text is carried. `EvidenceContentError.to_safe_error()` returns `SafeError(code, LLD05_SAFE_ERROR_SUMMARIES[code], retryable)`, and its `size` is what is written to `EvidenceItem.size` under LLD-02's invariants. That is the exact byte count for a complete-byte content fault, and the resolver-attested complete size, or null, for an acquisition fault. These codes never become LLD-01 `error.code`; they travel in items, in `OutcomeProvenance.error`, in `ReadbackResolveResult.dependency_fault`, or as `context.cause` (LLD-01 §4.3). `snapshot_too_large`, `context_value_missing` and `dependency_failure` are LLD-01 error codes, not registry entries.

| Code | Retryable | Summary |
|---|---|---|
| `source_mismatch` | no | Evidence reference does not match its declared source. |
| `source_missing` | no | Evidence is absent at its reference. |
| `evidence_too_large` | no | Evidence exceeds the configured size limit. |
| `malformed_archive` | no | Artifact archive does not hold exactly one acceptable evidence entry. |
| `malformed_json` | no | Evidence is not valid JSON. |
| `malformed_yaml` | no | Evidence is not valid YAML. |
| `malformed_xml` | no | Evidence is not valid JUnit XML. |
| `malformed_sarif` | no | Evidence is not valid SARIF. |
| `malformed_csv` | no | Evidence is not valid CSV. |
| `malformed_otlp` | no | Retained provenance is not valid OTLP JSON. |
| `invalid_utf8` | no | Evidence is not valid UTF-8. |
| `unsupported_media_type` | no | Evidence media type has no extractor. |
| `source_redirect` | no | Evidence source answered with a redirect, which is not followed. |
| `source_private_address` | no | Evidence source resolved to an address that is not authorized. |
| `source_timeout` | yes | Evidence source did not respond before the deadline. |
| `source_auth` | no | Evidence source refused the configured credential. |
| `source_unavailable` | per §6 status | Evidence source could not be reached. |
| `credential_missing` | no | A configured credential variable is not set. |

`source_timeout` means a deadline expired. For evidence, that is the §6 deadline (`EvidenceResolveRequest.timeout_ms`, default 60000 ms). For a context binding, it is `ContextRequest.timeout_ms` (§10). `source_redirect` from `gh-artifact` means a `3xx` the resolver did not follow under §6: a second redirect, a metadata redirect, or a `Location` that is not acceptable `https`.

Classification:

- **Item fault.** The first fetch for this outcome produces an outcome/content fault, persisted in an LLD-02 item form, which leads to a verdict.
  - Mismatch form (null errors): a normalization failure, a mismatch, an undeclared `3xx`, or a workflow-pin miss. `source_mismatch` appears as a SafeError only on `OutcomeProvenance.error`.
  - `not_fetched/undeclared`: undeclared rejection, or an undeclared host-control refusal.
  - `fetch_error`: `source_missing`, `evidence_too_large` or `malformed_archive`. The resolver raises `malformed_archive` as a cause like `source_missing`, and intake classifies it here.
  - `extract_error`: `malformed_*`, `invalid_utf8` or `unsupported_media_type`.
- **Intake dependency fault.** A declared `source_redirect`, a declared `source_private_address`, a `source_private_address` on a `gh-artifact` download-redirect follow-up from a declared or undeclared source, `source_timeout`, `source_auth`, `source_unavailable` or `credential_missing` refuses intake as LLD-01 `dependency_failure` with `context.cause` set to the code.
- **Assessment dependency fault.** The same causes while assessing, and `source_missing` after an earlier successful fetch, are `assessment_failed` with the LLD-06 cause (LLD-01 §4.3).
- **Readback dependency fault.** The same causes give `dependency_fault` with a null manifest; source/content faults stay in the manifest.
- **Drift fetch.** Any fault records `unknown`.

Logs/spans: scheme, normalized host hash, source-match, bytes, hash, media type, mutable, drift, producer trust, extractor, duration, error code, retryable; never content, bodies, headers, query, `Location` values, credentials, or context value.

Fixtures: `uri_normalization.json` (userinfo, controls, bad UTF-8, query-without-pattern, fragment-ignored, absolute and `file://host` paths), `source_wildcards.json`, `ssrf_hosts.json` (address-literal and declared-name authorization, mixed public/private answers, IPv4-mapped IPv6), `host_keys.json` (`example.com` vs `example.com:8443`, `:443` removal, credential scoping), `symlink_swap/`, `redirect_server/` (declared/undeclared `3xx` at intake, assessment, drift and readback), `mutable_snapshot/`, `shared_fetch/{keys,single_flight,failures,close,inline_preimage}.json`, `github_producers.json` (pin miss, pin match by full ref, by `workflow_sha` and by `refs/heads/` or `refs/tags/` short name, a pin split on its last `@`, a run `path` with no full ref giving null `workflow_ref` and a pin miss, a pin that equals only a `referenced_workflows` entry, non-`GitObjectId` `head_sha` giving `source_unavailable` with no byte request, expired artifact, foreign-host URLs; `ruleset_sourced` true for an active ruleset `workflows` entry matching path, repository id and ref, and for `workflow_run` on a protected `refs/heads/` branch; false for `pull_request`, `push`, `workflow_dispatch`, `pull_request_target`, `schedule` and `dynamic` runs outside those cases, for a `refs/pull/` ref, for an entry with no `ref`, for an evaluate-only ruleset, for a match only in `referenced_workflows`, for a null `workflow_ref`, and for a ruleset or branch read that returns `401`, `403`, `404`, `3xx`, an oversize body or unparsable JSON; never null), `github_artifact_archive/` (single entry of any name, several entries with one named exactly the artifact name, several with none or duplicate matches, empty archive, not a zip, selected directory, absolute name, drive prefix, `..` segment, symlink, hardlink, encrypted entry, unsupported compression, CRC-32 failure, entry decompressing past `max_bytes` while its header claims less, item hash and size equal to the entry bytes and never the zip), `github_download_redirect/` (one followed hop with no `Authorization` or token, second hop, metadata `3xx`, non-`https` or userinfo `Location`, private `Location` address authorized by a declared address literal or an equal declared host key, private `Location` address that fails both as `source_private_address`, oversize follow-up body), `git_resolver.json` (`-C` the workspace root, missing object or path as `source_missing`, committer time rather than author time, non-zero committer offset converted to UTC, tree id or unparsable `committer` line as `source_unavailable` with no worker-time fallback), `resolver_deadline.json` (60000 ms default, expiry per scheme, context binding timeout unaffected), `last_modified.json`, `readback/{resolved,mismatch,fetch_failure,parse_failure,inline_rejected,produced_at_host,manifest_hash}.json`, malformed corpora per extractor, `extracted_value_numbers.json` (decimal lexemes, exponents, ±(2^53−1) edges, JUnit `time`), `redaction_vectors.json` (replacement text, pattern order, replace-not-append), `otlp/{valid,wrong_trace,not_json,oversize,stored_hash}.json`, `context_templates.json` (placeholder in scheme/userinfo/host/port, dot segments, separators), `safe_error_registry.json`.

Tests: normalization/matching property tests; no-fetch-on-mismatch spy, including unnormalizable references; DNS rebinding, connect-only-to-checked-address and no-`Authorization`-before-peer-acceptance cases; redirect classification per path with no redirect body hashed or cached; `gh-artifact` download redirect followed exactly once, with the token sent only to `api.github.com`, no `Authorization` on the follow-up, resolve-check-pin and size caps on the follow-up, and `source_redirect` for any further hop; private-address authorization on the follow-up through a declared literal or equal declared host key only, never `allow_hosts`; workflow-pin comparison against the recorded producer only; `ruleset_sourced` set only by the ruleset read or the protected-branch `workflow_run` fallback, both sent only to `api.github.com` under the §6 deadline, with a failed read giving `false` and no fault, and the ephemeral `producer_unpinned` cap on every `false` producer; artifact evidence bytes taken from the selected zip entry only, with every archive-shape fault giving `malformed_archive` in the `fetch_error` form and no entry byte streamed before the central-directory checks pass; `git` committer-time attestation and its `source_unavailable` fault; resolver deadline default of 60000 ms and `source_timeout` on expiry for `git`, `https` and `gh-artifact`; private-host cases; traversal/symlink for relative, absolute and `file:` forms; streaming limits on decoded bodies and caller-cannot-raise-cap; snapshot/drift, including drift `unknown` on every fault class and `false` under submit+assess with no second fetch; undeclared worker-state recording (omitted → `modeled`, `computed` recorded for Gate 0); exact shared-fetch source/material key vectors and inline preimage; submit+assess immutable-byte and mutable-snapshot reuse; per-key concurrent single-flight; deterministic content-failure reuse; dependency failure eviction/retry; no cross-assessment reuse; close idempotence, spool removal, post-close rejection and best-effort memory zeroization; producer cap; `ExtractedValue` round trip of persisted snapshots; parser bombs/malformed corpus; readback committed-state assignment, `host` time fallback and exact domain-prefixed manifest hash; readback source/content failure representation; dependency fault returns no manifest/event input; assertion extraction equals manifest replay; redaction leak scan and stored-hash determinism; retained spans hash recomputed from the stored event; context host immutability, binding timeout and `response_sha256` preimage; SafeError message equals registry summary; resolver/extractor plugin conformance.

Implementation sequence: shared models/normalizer/safe-error registry → file/HTTPS + JSON/YAML slice → redaction → snapshots/drift → context → plugin registry → git/GitHub → remaining extractors → OTLP.

## 12. Acceptance checklist

- [ ] Fresh-context review validates all adversarial URI/SSRF fixtures.
- [ ] Mismatches, unnormalizable references and workflow-pin misses are never fetched.
- [ ] Redirect responses are never hashed or cached as content. They are never followed, except the single tokenless `gh-artifact` download redirect (§6). They are classified per §11 on every path.
- [ ] Undeclared `https` connects only to allow-listed host keys and checked, pinned addresses; credentials go only to their exact host key.
- [ ] Mutable evidence always grades the intake snapshot, and drift faults record `unknown`.
- [ ] Every extracted, snapshot, context and span value is `ExtractedValue` with in-domain integers.
- [ ] Item `sha256` is the raw source hash; snapshot, inline and span hashes are over redacted stored content with replacement text `[REDACTED]`.
- [ ] Producer trust cannot be promoted by Action/worker input.
- [ ] `ruleset_sourced` is a `bool` on every `gh-artifact` producer and is `true` only in the two §6 cases; `gh-artifact` evidence bytes are the selected zip entry, never the archive.
- [ ] Resolver/content/dependency faults expose enough data for LLD-06 attribution without leaking secrets; every SafeError message equals its registry summary.
- [ ] Acceptance metadata is completed before R1-15.

## 13. Decisions and downstream impact

TD-43 fixes state ordering, direct-root guard closure and failed-evidence persistence; TD-44 fixes the replayable committed-readback manifest contract. For evidence items the raw source hash remains the identity; for retained provenance AD §6.8 makes the recorded `sha256` the hash of the stored redacted spans.

The evidence resolver deadline is the 60-second packet constant in §4 and §6, with no configuration key. The single `gh-artifact` download redirect, followed without the token, is defined in §6.

`ruleset_sourced` (AD §7.3, §9.6, TD-39) is a `bool` for every `gh-artifact` producer. It is `true` only for a repository-ruleset required workflow, shown by a ruleset read on `api.github.com` under the existing §6 host and token rules, or for the protected-branch `workflow_run` fallback. It is `false` for every other run, whatever the event, and is never derived from `referenced_workflows`, `event != "pull_request"` or `event == "dynamic"` (§6 Ruleset source). In ephemeral mode every `false` producer is capped at `modeled` with `producer_unpinned`.

`gh-artifact` evidence bytes are the sole zip entry, or, when there are several, the entry named exactly the artifact name. Hash, size and extraction use those bytes. Any other archive shape, including absolute paths, traversal, symlinks and hardlinks, is the content fault `malformed_archive` (§6 Artifact bytes).

Downstream impact (per README ownership rule; not edited here):

- **LLD-02 §5 (`OutcomeProvenance`)**: retype `spans` from `JsonValue | None` to `ExtractedValue | None` and validate `stored_sha256 == sha256`, so retained OTLP decimals keep their tagged lexical form (§9).
- **LLD-02 evidence invariants**: add `malformed_archive` to the acquisition/stream faults that use `fetch_error` with a null hash, next to `source_missing` and `evidence_too_large` (§6 Artifact bytes).
- **LLD-06 content-code mapping**: map `malformed_archive` to `malformed_evidence`.
- **LLD-02 `ArtifactProducer.ruleset_sourced`**: the type stays `bool | None`. A `gh-artifact` producer always sets a `bool`, and null remains only for producers of other kinds (§6 Ruleset source).

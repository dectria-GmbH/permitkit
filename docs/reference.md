# Reference

A code never changes its meaning once released. New codes can appear in a minor release. Treat
an unknown decision reason as a deny. The exported objects `reasonCodes`, `reasonHints`,
`approvalRejectionCodes` and `approvalReasonCodes` hold a short text for each of these codes at run
time.

## Decision reasons (`decide`, `explain`, `evaluate`, `decideActions`)

| Code                             | Outcome             | Meaning                                                                                                 |
| -------------------------------- | ------------------- | ------------------------------------------------------------------------------------------------------- |
| `granted`                        | `allow`             | A grant of one of the subject's roles covers the request.                                               |
| `approval_required`              | `approval_required` | A grant covers the request, and a dual-approval rule applies to it.                                     |
| `invalid_request`                | `deny`              | The request does not match the schema or exceeds the size bounds, for example a missing or empty scope. |
| `policy_version_mismatch`        | `deny`              | The request pins a policy version or digest that is not the loaded policy.                              |
| `unknown_permission`             | `deny`              | The permission is not in the catalogue.                                                                 |
| `no_grant`                       | `deny`              | No grant of the subject's roles includes the permission.                                                |
| `scope_mismatch`                 | `deny`              | A grant includes the permission, but a scope does not cover the resource.                               |
| `limit_exceeded`                 | `deny`              | A grant includes the permission, but a limit does not cover the resource.                               |
| `denied_by_rule`                 | `deny`              | A deny rule matches, and none of its `exemptRoles` covers the resource. Deny rules win over grants.     |
| `agent_grant_missing`            | `deny`              | An agent acts without a grant.                                                                          |
| `agent_grant_principal_mismatch` | `deny`              | An agent grant in the chain belongs to another principal, or a prior actor's grant names another agent. |
| `agent_grant_actor_mismatch`     | `deny`              | The agent grant was issued to another agent id.                                                         |
| `agent_grant_not_yet_valid`      | `deny`              | The agent grant starts after the request time.                                                          |
| `agent_grant_expired`            | `deny`              | The agent grant expired at or before the request time.                                                  |
| `agent_grant_revoked`            | `deny`              | The agent grant was revoked at or before the request time.                                              |
| `agent_grant_insufficient`       | `deny`              | The agent grant does not cover the request.                                                             |
| `sod_role_conflict`              | `deny`              | The subject holds both a requesting and an approving role (if configured).                              |

A personal API token, or an OAuth grant to a client, is an agent grant: the token id is the
`agentId` and the token expiry is `expiresAt`. See [Personal API tokens and OAuth
grants](../README.md#personal-api-tokens-and-oauth-grants) in the README.

The order of checks is: input shape, pinned policy version, catalogue, agent grant validity,
deny rules, grants of the principal, agent grant coverage, separation of duties, approval rule.
The first failing check gives the reason. If the library fails internally (for example a bug in
permitkit, or a built-in that was changed before permitkit loaded), the result is a deny with
`invalid_request`, also for a request that would be valid. A built-in that caller code replaces
after permitkit loads changes no decision (see the README threat model).

## Decisions without the request digest

`decide(policy, request, { requestDigest: false })` returns the same decision as
`decide(policy, request)`, without the `requestDigest` field. The field is absent, not `null`:
`null` means an invalid request. The type is `DecisionWithoutDigest`, so code that reads the
field or passes the result to `toDecisionRecord` does not compile. The options must be the literal
`{ requestDigest: false }`: a boolean variable or a non-const object does not compile.

- The digest is SHA-256 over the canonical request. It is about half of the CPU cost of a
  decision (see `test/decide-benchmark.test.ts`).
- Only an own data property `requestDigest` with the value `false` turns the digest off. Any
  other options value computes the digest: an inherited key, a getter, a revoked proxy or a
  proxy whose trap throws. A proxy that reports `requestDigest: false` as own data turns it off.
- If the digest computation itself fails inside permitkit, the default path gives the deny with
  `invalid_request` (see Errors). The opt-out does not run that step, so it decides normally.
- `toDecisionRecord` reads `requestDigest` as an own data property. It throws `digest_missing`
  if the value is not a string or `null`: for such a result, for a copy of it, and for any other
  decision without the field. A `null` digest passes only for the reason `invalid_request`.
  Before this option it built a record without a digest.
- `decideAndRecord`, `reevaluate`, `explain`, `evaluate` and `evaluateApprovals` take no such
  option. They always compute the digest.
- `decideActions` takes no such option. It never computes a request digest, and its entries
  have no `requestDigest` field.
- A pinned policy version or digest (`context.policyVersion`, `context.policyDigest`) is checked
  as before. `decision.policy.digest` is the policy digest and is always present.
- For `approval_required`, call `requestDigest(policy, request)` when you store the request.
  Approvals bind to that value.

## Many actions (`decideActions`)

`decideActions(policy, request, actions?)` decides several actions on one resource for one
subject, for example to list the tools or buttons that a user may use. `request` is an access
request without `action`. Entry `i` of the result has the `outcome`, `allowed`, `reason`, `rule`
and `approval` that `decide(policy, { ...request, action: { name: actions[i] } })` gives. Without
`actions`, it decides every action that the catalogue lists for `resource.type`, in catalogue
order, and none for a type that the catalogue does not list. Without a list, every catalogue action
of the resource type is decided, with no cap: the catalogue is operator data.

The request is copied and validated once per call, with the size bounds of a request minus the two
values of an action, so a plain-data request passes here exactly if it passes `decide()` with a
valid action. A request that is not plain data (a getter, a hidden key, a proxy on Node) is refused
here, also where `{ ...request, action }` would copy it into a plain object that `decide()` accepts.
No request digest is computed. So the call costs much less than one `decide()` call per action:
the request is validated once, and each distinct action adds only its own evaluation.
`test/cost.test.ts` checks that 30 actions cost at most a quarter of the CPU time of 30
`decide()` calls.

Each distinct action name is decided once per call, and an equal name gets an equal entry (a
separate object) at its position. So the cost grows with the number of distinct actions, not with
the length of the list. The worst case is a list of 1,000 distinct names, which is up to 1,000
evaluations of the permission checks in one call.

| Input or result | Rule                                                                                                                                                                                 |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `request`       | A request without `action`. A request that has an `action` key is refused: `valid` is `false`, and every listed action is a deny with `invalid_request` (no entries without a list). |
| `actions`       | A plain array of at most 1,000 items, read as data. Anything else (a proxy on Node, getters, holes, named properties) gives `valid: false` and no entries.                           |
| Each item       | Not a string, or not a valid action name (1 to 128 characters): a deny with `invalid_request` for that item. Duplicates give one entry each.                                         |
| `valid`         | `false` if the request is not valid or the list cannot be read.                                                                                                                      |
| `policy`        | The version and digest of the policy, as in `Decision.policy`.                                                                                                                       |
| `actions[i]`    | `action` (the item, or `null` if it is not a string), `permission` (`<resource.type>:<action>`, or `null` if the request or the name is not valid), then the decision fields.        |

An entry has no `policy` and no `requestDigest`, so it is not a `Decision`: TypeScript refuses it
as the argument of `toDecisionRecord()`, and in plain JavaScript `toDecisionRecord()` throws
`digest_missing` for it. Use the entries to show what a user may do. Before an action runs, call
`decide()` or `decideAndRecord()` for that action: the decision then carries the request digest
that approvals and audit records bind to.

## Approval results (`evaluateApprovals`)

How to await the result safely: see "Promises in `evaluateApprovals`" in the README threat model.

| Code                             | Outcome   | Meaning                                                                                                          |
| -------------------------------- | --------- | ---------------------------------------------------------------------------------------------------------------- |
| `approved`                       | `allow`   | Enough distinct, eligible approvals exist.                                                                       |
| `approvals_pending`              | `pending` | Fewer eligible approvals exist than the rule requires.                                                           |
| `approval_window_expired`        | `deny`    | The approval window closed before the evaluation time.                                                           |
| `approval_not_required`          | `allow`   | No approval rule applies to the request.                                                                         |
| `requester_denied`               | `deny`    | The requester no longer holds the permission. See `requesterDecision`.                                           |
| `not_approvable_at_request_time` | `deny`    | At its request time, the request was not `approval_required` under this rule.                                    |
| `sod_history_missing`            | `deny`    | The prior-request check is on, or the input has a separation rule, but the input has no `priorRequests`.         |
| `sod_contributors_missing`       | `deny`    | The input has a separation rule without a `contributors` list.                                                   |
| `separation_invalid`             | `deny`    | The separation rule does not match its schema. Never falls back to the policy flags.                             |
| `separation_rule_missing`        | `deny`    | The policy sets `perRequestRule: "required"`, and the input has no separation rule.                              |
| `separation_conflict`            | `deny`    | The rule allows self-approval with strict role separation, which excludes it.                                    |
| `separation_policy_conflict`     | `deny`    | The rule waives a check that a policy flag requires, or is strict under an approval rule without approver roles. |
| `requester_role_conflict`        | `deny`    | The rule is strict, and the requester holds an approver role of the approval rule.                               |
| `too_many_approvals`             | `deny`    | The input holds more than 20 approvals. Checked before the input is read.                                        |
| `input_too_large`                | `deny`    | The request or the whole input exceeds the size bounds below.                                                    |
| `invalid_input`                  | `deny`    | The input does not match the schema, is not plain data, or is inconsistent.                                      |

The order of checks is: approval count, size bounds, input shape, separation rule shape, time,
request digest, the requester's decision now and at request time, approval rule, window, prior
requests for the policy flag, a missing rule where the policy requires one, rule conflicts,
the two lists of the rule, prior request permissions, the requester's roles under a strict rule,
then each approval.

## Separation rule per request (`ApprovalInput.separation`)

The consumer stores a versioned copy of its separation rule with each request and passes it in.
permitkit applies the copy as given. It does not look up the rule and does not know whether the
version is still current: the consumer checks the version at the decision, at the last required
approval and at execution. The rule is not part of `requestDigest`, so the digest of a request
does not change with the rule.

| Field                 | Values                               | Effect                                                                                                                                                                                                                                                |
| --------------------- | ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `version`             | 1 to 128 characters                  | The result carries it.                                                                                                                                                                                                                                |
| `requesterMayApprove` | `true` or `false`                    | Rule A. Only `true` allows the requester to count as one of the `approvers` distinct approvers. The required number does not change.                                                                                                                  |
| `roleSeparation`      | `"off"`, `"simple"` or `"strict"`    | Rule B. `"simple"`: no contributor and no approver whom `priorRequests` lists with the permission approves. `"strict"`: the same, and no approver holds a role with a grant for the permission, and the requester holds no approver role of the rule. |
| `contributors`        | list of principal ids, `[]` for none | Who contributed to the subject. Required: absent refuses with `sod_contributors_missing`, never read as empty.                                                                                                                                        |

The same-type check reads the existing `priorRequests` input: earlier requests by the approvers,
from the caller's records. The caller decides their scope, for example every request for the
permission or only the requests for the same subject. permitkit refuses an approver only if an
entry has the approver's id and the requested permission; it applies no other filter, so a
narrower list refuses fewer approvers. A `PriorRequest` has no subject field, so permitkit cannot
filter the history by subject: if you scope it to one subject, pass only those entries.
With a separation rule, `priorRequests` is required:
absent refuses with `sod_history_missing`, never read as empty. The permission of each entry must
be in the catalogue. permitkit checks this only if the policy sets `requesterNeverApprovesSameType`
or the input has a `separation` rule, and then an unknown permission gives `invalid_input` once
the earlier checks pass.
Both lists are also required when the rule
waives Rule B, because the result reports each waived check.

Where `requesterMayApprove` is `true`, simple Rule B does not apply: a contributor and an
approver listed in `priorRequests` may approve. `"strict"` with `requesterMayApprove: true` refuses
with `separation_conflict`. A request that an agent makes for a principal counts as the principal's
own request: the principal approves it only where self-approval is allowed, and an agent in the
chain never approves. An agent approver is refused under every rule (`approver_not_human`,
`approver_is_delegated`).

`decide()` does not see the per-request rule. Under a strict rule, a requester with an approver
role gets `approval_required` from `decide()` and is refused only by `evaluateApprovals`
(`requester_role_conflict`). A caller that wants the refusal at request time checks it itself.

The rule only tightens the policy's `separationOfDuties` flags. A rule that waives what a flag
requires refuses with `separation_policy_conflict`: `requesterNeverApprovesSameType` with
self-approval or `roleSeparation: "off"`, and `exclusiveRequestAndApproveRoles` with
self-approval. A consumer that passes the rule per request sets both flags to `false` and sets
`perRequestRule: "required"`, so that an input for a request that needs approval and has no rule
refuses (`separation_rule_missing`, checked in the order above). Without `perRequestRule`, an input
without a rule is evaluated as before: the requester never approves, and only the flags apply. Such
an input skips the contributor check silently, because only a rule carries `contributors`. A
deployment that uses contributors should set `perRequestRule: "required"`.

All id comparisons in these checks are exact string comparisons: the requester, the approvers,
`contributors` and `priorRequests[].principalId`. Case and whitespace matter, and permitkit does
not normalize them. Pass one canonical form of each id everywhere.

`ApprovalDecision.separation` holds the applied rule (`version`, `requesterMayApprove`,
`roleSeparation`) or `null`. `ApprovalDecision.waived` lists, for each counted approver with a
waived check, the checks that the rule waived, in the order `requester`, `contributor`,
`same_type`.

## Approval rejections (`ApprovalDecision.rejected`)

An entry can have a `detail` string. It can hold text from the input (a proof type) or the
`reason` that a verifier returned, so escape it before you render it.

| Code                       | Meaning                                                                                                                  |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `approval_invalid`         | The approval does not match the approval schema.                                                                         |
| `approver_not_human`       | Only a human principal can approve.                                                                                      |
| `approver_is_delegated`    | An approval given through an agent does not count.                                                                       |
| `requester_cannot_approve` | The requesting principal (unless the separation rule allows self-approval), or an agent in its chain, cannot approve.    |
| `duplicate_approver`       | This approver was already counted.                                                                                       |
| `digest_mismatch`          | The approval names another request digest.                                                                               |
| `approved_before_request`  | The approval time is before the request time.                                                                            |
| `approved_after_expiry`    | The approval time is after the approval window closed.                                                                   |
| `approved_in_future`       | The approval time is after the evaluation time.                                                                          |
| `approver_role_missing`    | The approver holds none of the approver roles for this resource.                                                         |
| `approver_denied_by_rule`  | A deny rule for the permission matches the approver, and none of its `exemptRoles` covers the resource for the approver. |
| `approver_not_permitted`   | The approver does not hold the permission (rules without roles).                                                         |
| `sod_role_conflict`        | The approver also holds a requesting role (if configured).                                                               |
| `sod_prior_request`        | `priorRequests` lists the approver with the requested permission (if configured).                                        |
| `sod_contributor`          | The separation rule lists the approver as a contributor, and Rule B applies.                                             |
| `proof_missing`            | The rule requires a proof and the approval has none.                                                                     |
| `proof_type_not_allowed`   | The rule's `proofTypes` do not include the proof's type.                                                                 |
| `proof_mismatch`           | The proof names another approver or another request digest.                                                              |
| `proof_verifier_missing`   | No verifier is registered for the proof type.                                                                            |
| `proof_invalid`            | The verifier rejected the proof, threw, or echoed other values.                                                          |

`proof_invalid` also covers two cases that the verifier does not decide. `detail` names them:
`a then on, or a changed parent of, a built-in prototype, or a replaced Promise.prototype.then,
Promise.prototype.constructor or Promise[Symbol.species]` (checked before and after each verifier
call, and set if the captured `then` throws for the verifier's promise), and
`verifier returned a thenable that is not a native promise`. The first check reads the
ECMAScript built-in prototypes that permitkit captured at load, for example Object.prototype,
Error.prototype, Map.prototype and the typed array, iterator and Intl prototypes, so a lasting
`then` there is caught. It also compares the prototype of each of them with the one at load, so
an object with a `then` put into their prototype chain is caught. The list is not complete.
Under the `react-native` bundler condition, permitkit does not capture
%AsyncGeneratorFunction.prototype%, %AsyncGeneratorPrototype% and %AsyncIteratorPrototype%, on any
engine: also on JavaScriptCore or in a web build that sets the condition. A verifier result that
inherits from them is not checked there. The condition is meant for Hermes, which has no async
generators. If a future Hermes supports them, the check stays off under the condition.
%SegmentsPrototype% and %SegmentIteratorPrototype%, the prototypes of the results of
`Intl.Segmenter`, are not checked: reaching them needs a `new Intl.Segmenter` at load, which
costs about 10 to 20 ms. Built-in constructors, for
example `Error` itself, and namespace objects, for example `Math` and `JSON`, are not checked:
a function result is covered only through Function.prototype and the captured function
prototypes. Host objects are not checked:
every host object, for example DOMException, Buffer, Response, Request, Headers, URL, Blob,
EventTarget, AbortSignal, Event, CryptoKey, streams and WebAssembly objects, the Node error
classes whose `code` starts with `ERR_` (for example the error from `Buffer.alloc(-1)`), and
engine objects such as V8 CallSite objects.
Never return one, for example a caught DOMException or `ERR_*` error. Never return a Proxy
either, also one around an object without a prototype. permitkit does not detect or refuse a Proxy.
A handler object without its own `get` inherits a lasting `Object.prototype.get`, and the engine
uses it as the `get` trap. It answers the `then` read when an async verifier's promise resolves
with the Proxy. For this read the target does not matter. It also answers permitkit's own reads of
`valid`, `reason`, `approverId` and `requestDigest`, for a sync verifier too, if the target has
that own key.
The check does not see a `then` on the prototype of a class of caller code, or a `then` or a new
parent that is set, and undone again, before permitkit's check after the verifier call: return
the result as an object without a prototype, also for a function result.
The capture happens at load, so permitkit must load before untrusted code;
code that runs first can replace a constructor, and permitkit then captures the prototype of the
replacement. The load of permitkit calls live built-ins too, among others
`Array.prototype.values`, `Map.prototype.entries`, `Set.prototype.values`,
`String.prototype[Symbol.iterator]`,
`RegExp.prototype[Symbol.matchAll]` (which reads the getter of `RegExp.prototype.flags`),
`Iterator.prototype.map` and `Iterator.from` where the runtime has them, the constructors `Map`,
`Set` and `WeakSet`, `Object.getPrototypeOf`, `Object.hasOwn`, `Object.create`, `Object.freeze`,
`Reflect.apply` and `Reflect.getOwnPropertyDescriptor`. Code that runs first also runs during the
load. Other modules of permitkit also read or call built-ins at load, so import permitkit before
any code that you do not trust.
A captured prototype that becomes frozen later gains no `then`, and an own or
inherited `then` on it is still caught. A global replaced after load, for example
`globalThis.Error = X`, makes objects with `X.prototype`, which permitkit never captured: this
is the limit of a class of caller code, with the same remedy. The second
covers a verifier that returns a thenable that is not a native promise, for example a query
builder of an ORM: such a result never counts. Make `verify` an `async` function that awaits
the builder. In an async `verify`, `return await` a library promise and never return it
directly. `return await` removes the extra `then` read at return. Every `await` inside
`verify`, this one too, still reads `Promise.prototype.constructor`. A hook that is set and
removed in that window is not seen, the same limit as a self-removing `then`.

## The subject id

`subject.id` is required, but only a few rules read it. If `act` is `null`, the decision comes from
`action`, `roles`, `type`, the resource and `context`. The id does not change it. If an agent acts,
the id can change the decision, because each agent grant must match the subject (see "Agent
grants" below).

In some apps no decision depends on who the human is. An example is a read-only viewer where every
visitor gets the same rights. Such an app can pass one of these ids:

- One constant id for all visitors.
- A stable pseudonym, one per human, that cannot be traced to a person.

Use the same id for a human everywhere: as requester, approver, contributor and prior requester.
Never reuse an agent id as the id of a human. Never pass an id that changes per session or per
request for the same human. Approvals and separation of duties compare ids. With a changing id,
one human can approve their own request or count as two approvers.

If any of the following applies, do not pass a constant id. Each item names the rule and the wrong
result with a shared id. A stable pseudonym, one per human, keeps each rule correct.

- Approvals (`evaluateApprovals`). The requester, the approvers and the agents in the actor chain
  compare by id. If two humans share an id, the requester's id also blocks every approver with it
  (`requester_cannot_approve`), unless the separation rule allows self-approval. Two approvers
  with the same id count once (`duplicate_approver`), so dual approval cannot be reached.
- Separation of duties. `priorRequests` (`principalId`) and `contributors` match by id
  (`sod_prior_request`, `sod_contributor`), where the rule is on. With a shared id, an entry for
  one person bars every approver who shares the id.
- Agent grants. The grant's `principalId` and `principalType` must equal the subject's `id` and
  `type` (`agent_grant_principal_mismatch`). `decide()` and `scopeFilter` both run this check. With
  a shared id, a grant issued for one visitor is valid for all visitors who share the id.
- Proofs. A proof binds the approver id (`proof_mismatch`). A proof proves only that the approver
  with this id approved, so with a shared id it cannot tell the humans apart.
- Request digest and audit record. The digest covers the policy, the principal type and id, the
  actor chain with its grants, the action, the resource and the time. The resource part includes
  its properties. The audit record's actor chain lists the principal type and id. With a shared
  id, two humans who send the same request get the same digest. Approvals bind to the digest
  (`digest_mismatch`), so approvals for one human's request also count for the other human's
  request. The record cannot tell the humans apart.

Except for the agent grant check, the id has no effect on roles, scopes, limits, deny rules and
`scopeFilter`. The id is a non-empty string of at most 256 characters. Ids compare as exact
strings.

## Errors

permitkit throws only for programming and configuration errors. Decisions never throw for bad
requests, including throwing getters and revoked proxies; they deny. `decide`, `explain`,
`evaluate`, `decideActions` and `scopeFilter` throw only `policy_unknown`. Any other failure inside
`decide`, `explain` and `evaluate`, for example from a built-in that was changed before permitkit
loaded, gives a deny with reason `invalid_request`, `rule: null` and `requestDigest: null`.
`decideActions` handles a failure in three ways. A failure while it decides one action gives
a deny with `invalid_request` for that action only; its `permission` stays set. A failure while it
copies or validates the request, or while it reads the clock, gives `valid: false` with one
`invalid_request` deny per listed item, and no entries without a list. A failure anywhere else
in the call, or in reading the list, gives `valid: false` and no entries. An item that is not a
valid action name is a deny for that item and keeps `valid: true`. Entries of `decideActions`
have no `requestDigest` field, not even `null`. A failure inside `scopeFilter` gives kind `none`
with reason `invalid_request`. Only its own work bound gives `per_row` with `too_complex`.
`catalog_invalid` is also thrown when `compilePolicy` gets a catalogue that `defineCatalog` did not
create. `canonicalJson` and `digest` throw `not_canonical`, never a raw error: for objects whose
prototype is not `Object.prototype`, `null` or `Array.prototype`, built-ins that the runtime's
checks identify by their internal slots (on Node a `Map` or `Date`, also with a swapped prototype;
fewer kinds in other runtimes, see below), symbol or non-enumerable keys, getters and setters (which
are not run), array holes and named array properties, revoked proxies, and input too deep to walk.
On Node, every proxy is refused too. In a runtime without `process` (for example Cloudflare Workers
without `nodejs_compat` and with a compatibility date before 2026-08-04), a proxy cannot be
detected: it serializes as the data it reports, and its traps run. There, a built-in whose kind only
a check that throws could identify serializes as its own keys when its prototype is set to
`Object.prototype` or `null`, and as `{}` if it has none: a `Map`, `Set`, `WeakMap`, `WeakSet`,
`Date`, `Promise`, `ArrayBuffer`, `SharedArrayBuffer`, boxed number, boolean, symbol or bigint,
generator, and `Map` or `Set` iterator. Node refuses all of them. JSON input cannot produce such an
object (decided 2026-11-24, see the README threat model). Typed arrays, `DataView`s and errors
(where `Error.isError` exists) are still refused there, also with own keys. A boxed string, an
`arguments` object and any other object with a non-enumerable own `length` are refused too. An
object that keeps its data in `#private` fields or in slots that permitkit cannot identify (a `URL`,
a `WeakRef`, an `Intl` object, an array or string iterator), with its prototype set to
`Object.prototype`, serializes as `{}` in every runtime. The threat model in the README lists the
checks per runtime. Pass plain JSON data.

| Code                        | Thrown by                                                                                                                              | Meaning                                                                    |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `catalog_invalid`           | `defineCatalog`                                                                                                                        | The catalogue definition is not valid. See `issues`.                       |
| `policy_invalid`            | `compilePolicy`                                                                                                                        | The policy document is not valid. See `issues`.                            |
| `policy_schema_unsupported` | `compilePolicy`                                                                                                                        | The document has another `schema` value than 2. No automatic migration.    |
| `policy_unknown`            | `decide`, `explain`, `evaluate`, `decideActions`, `evaluateApprovals`, `reevaluate`, `decideAndRecord`, `requestDigest`, `scopeFilter` | The policy did not come from `compilePolicy`.                              |
| `request_invalid`           | `requestDigest`                                                                                                                        | The request does not match the schema.                                     |
| `options_invalid`           | `evaluateApprovals`                                                                                                                    | The options are not `{ verifiers: [...] }`, or two verifiers share a type. |
| `digest_missing`            | `toDecisionRecord`                                                                                                                     | The decision has no `requestDigest`, for example from the opt-out.         |
| `not_canonical`             | `canonicalJson`, `digest`                                                                                                              | The value has no exact JSON form, or is not plain data.                    |

Each `PermitkitError` has `code`, `hint` and, for validation errors, `issues` with `path`,
`message` and `hint`. The codes are stable. The wording of issue messages is not part of the API
and can change in any release, so match on `code`, and on the reason code of a decision.

`PermitkitError.is(value)` returns `true` for every instance that the `PermitkitError`
constructor of this copy of permitkit built: the errors that permitkit throws, errors that you
create with `new PermitkitError(...)`, and instances of subclasses. It returns `false` for an
error from another copy of the package (a second install or another bundle), for an object made
with `Object.create(PermitkitError.prototype)`, for object literals, `null` and primitives. It
never throws. It checks a private field, so it runs no caller code: no Proxy trap and no getter,
and it does not read the prototype chain.
`instanceof` reads the prototype and runs the `getPrototypeOf` trap of a thrown Proxy, which can
throw inside your `catch` block. Use `PermitkitError.is(error)` in a `catch` block that can see
errors from code you do not control, and wherever a check must not throw:

```ts
try {
  policy = compilePolicy(catalog, document);
} catch (error) {
  if (!PermitkitError.is(error)) throw error;
  log(error.code, error.issues);
}
```

The private field also makes the `PermitkitError` type nominal. An object literal with `code`,
`hint` and `issues` no longer satisfies the type; create errors with `new PermitkitError(...)`.
`name` stays a writable `string`, so a subclass can set its own name.

## Scope filters (`scopeFilter`)

`scopeFilter(policy, query)` answers "on which resources of this type may this subject do this
action" as data, so that a list query can filter in the database instead of calling `decide()`
per row. `query` is an access request without a resource instance: `subject`, `action`,
`context`, and `resource: { type }`. It passes the same size guard and validator as a request to
`decide()`. A query whose resource has `id` or `properties` is refused. `scopeFilter` throws only
`policy_unknown`; an invalid query and any internal failure give `none` with reason
`invalid_request`.

Every kind except `per_row` admits exactly the resources for which `decide()` gives `allow`, for
the same subject, action and context. A resource for which `decide()` gives `approval_required`
is not admitted. This holds for every resource whose request is valid, that is whose properties
are within the request bounds and are strings, finite numbers, booleans or `null`, or lists of
strings on a list property (see [List properties](#list-properties-listscopes)); `decide()` denies
any other resource with `invalid_request`. The bounds count the whole request: a subject
that uses up most of them (for example a very large agent grant) leaves no room for properties,
and `decide()` then refuses every resource while the filter can still admit some.

| Kind      | Fields                            | Meaning                                                                                                                                                                                                                                   |
| --------- | --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `all`     | `policy`                          | Every resource of the type.                                                                                                                                                                                                               |
| `any`     | `matches`, `policy`               | A resource that meets every condition of at least one entry of `matches`. Each entry is a non-empty list of conditions.                                                                                                                   |
| `none`    | `reason`, `policy`                | No resource. `reason` is `invalid_request` if the query was refused or `scopeFilter` failed inside; otherwise a reason code that `decide()` gives for every resource of the type, or `null` if the reasons differ or were not worked out. |
| `per_row` | `reason: "too_complex"`, `policy` | No filter: the filter would exceed the bounds below. Call `decide()` for each resource.                                                                                                                                                   |

`policy` holds the `version` and `digest` of the policy, as in a decision. Treat a kind that you
do not know as `per_row`.

Conditions. Each condition names one resource `property`, and includes a type test: a missing
property, `null` or a value of the other type never meets it.

| Kind           | Fields       | Met when the property is                                                     |
| -------------- | ------------ | ---------------------------------------------------------------------------- |
| `in`           | `values`     | a string, and one of `values`.                                               |
| `not_in`       | `values`     | a string, and none of `values`.                                              |
| `overlaps`     | `values`     | a list of strings that shares at least one value with `values`.              |
| `not_overlaps` | `values`     | a non-empty list of strings that shares no value with `values`.              |
| `range`        | `min`, `max` | a finite number from `min` to `max`, both inclusive. `null` is an open side. |
| `below`        | `value`      | a finite number less than `value`.                                           |

Where the conditions come from: grant scopes, assignment scopes and agent grant scopes give `in`,
or `overlaps` on a list property of the queried type; the deny rules that apply to the subject give
`not_in`, or `not_overlaps` on a list property (a resource escapes a deny rule through any one of
its scope properties), and the subject's assignments of the rule's `exemptRoles` give `in`, or
`overlaps` on a list property (a resource that such an assignment covers is exempt from the rule);
grant and agent grant limits give `range`; an approval `threshold` gives `below`. Within one entry,
the conditions on one property are merged where the merge keeps the meaning: one `in` or `not_in`,
or a `range` and a `below`, or one `not_overlaps` next to one or more `overlaps`. Two `overlaps`
conditions are not merged: a list that shares a value with `A` and a value with `B` need not share
a value with both. Each must hold. An `overlaps` whose values contain all values of another
`overlaps` on the same property is dropped, and the values of the `not_overlaps` are removed from
each `overlaps` (an entry whose `overlaps` loses every value is dropped). An entry is a list of
conditions that must all hold. Do not key the conditions of an entry by property: `overlaps` can
occur more than once for the same property in one entry. `values` lists are non-empty, sorted by
code unit and without repeats, and properties are sorted by name. Treat a condition kind that you do
not know as "this filter cannot be applied" and call `decide()` per resource.

A condition can name a property that the catalogue does not declare as a scope, or an `in`
condition can name a limit property: assignment scopes and agent grant scopes in the request are
not checked against the catalogue. Such a condition still has its meaning above; on a column of the
other type it matches no row.

Bounds: at most `maxFilterMatches` (256) entries in `matches` and at most `maxFilterConditions`
(4,096) conditions over all entries, both also while the filter is built, and a work bound of
500,000 units per call. A unit is charged for each role grant and agent grant entry that the call
visits, also one that gives no entry, and for each permission compared in it; 16 units for each
conjunction of conditions that it builds; one unit for each distinct exempt role of a deny rule that
applies and for each assignment of such a role that it visits; one unit per condition and per value
merged; one more for each 64 characters of a property name, a value or an internal entry key; one
unit per four comparisons to sort the property names of a conjunction (about `n` times log2(`n`)
comparisons for `n` conditions, times the units of the longest name); once per scope condition,
these units again for building it (for the scope of an exempt assignment, once per call), and for a
value list of `n` values twice these units times log2(`n`) for sorting it; and the units of the
values that each subset test of two `overlaps` conditions on one property reads. The work bound
covers everything that `scopeFilter()` does in addition to what every call of `decide()` does. Not
charged are the steps that `decide()` also runs: validating the query, the checks that read no
resource property (pinned policy, catalogue, agent grant chain), one pass over the deny rules and
the separation of duties check. `scopeFilter()` computes no request digest. The work bound is not a
multiple of the cost of `decide()`: `decide()` stops at the first grant that covers a resource and
can cost far less on the same input. The cost tests of the repository run the most expensive inputs
that we found, all valid for the validators, and require each to cost at most 20 times `decide()` on
one covered resource plus 50 ms of CPU, measured in the same run. Entries that have exactly one `in`
condition, or exactly one `overlaps` condition, and differ only in its values are merged into one
entry with the union of the values. So many role assignments that each scope one value of the same
property give one entry under a grant whose scope is `all` or names only that property. A grant
scope or an agent grant scope on another property gives each entry a second condition, and such
entries are not merged. Each deny rule that applies with `n` scope properties can multiply the
number of entries by `n`, plus one for each assignment of its exempt roles that has a match scope.
Over a bound, the result is `per_row`, also where the roles of the request hold so many grants that
visiting them uses the work bound. Because the bounds hold while the filter is built, the result can
be `per_row` where a later step would have dropped entries (for example entries that the agent grant
contradicts), or where an entry without conditions would have given `all`.

How to apply a filter in SQL: [docs/database-enforcement.md](database-enforcement.md).

## List properties (`listScopes`)

A catalogue entry can declare `listScopes`: names of resource properties whose value is a list of
strings, for example the groups that may see a document. A name may be in only one of `scopes`,
`listScopes` and `limits` (`catalog_invalid`). `listScopes` must be an array, `null` or missing; any
other value is `catalog_invalid`. A policy scope (grant or deny rule) may name a list
property like a scope property. The catalogue digest of a catalogue without `listScopes`, or with
an empty `listScopes`, is the same as before the key existed.

```ts
const catalog = defineCatalog({
  document: { actions: ["read"], scopes: ["release"], listScopes: ["audience"] },
});

// resource.properties: { release: "public", audience: ["g-sales", "g-all"] }
// subject.roles: [{ role: "reader", scope: { kind: "match", properties: { audience: ["g-sales"] } } }]
```

Validation, before the request digest (so `invalid_request` keeps `requestDigest: null`):

- A list value is an array of 0 to 1,000 strings, each at most 4,096 characters. Repeats are allowed
  and have no effect.
- A list is valid only on a property that the catalogue declares in `listScopes` of
  `resource.type`. A property in `listScopes` must be a list, `null` or missing. Every other mix is
  `invalid_request`: a list on any other property, or a string, number or boolean on a list
  property.
- `decide`, `explain`, `evaluate`, `decideActions`, `requestDigest`, `scopeFilter`,
  `decideAndRecord`, `reevaluate` and `evaluateApprovals` check against the catalogue of their
  policy. `parseRequest` has no policy and refuses every list.
- `toDecisionRecord` has no policy either. It accepts a list of strings on any property, so that
  the record of an allowed decision keeps its request. `reevaluate` checks the lists against the
  catalogue of its policy, and gives `not_replayable` for a list that the catalogue does not
  declare.

Matching:

| Element                                   | Rule on a list property                                                                                                            |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Grant, assignment, agent grant scope      | Covers if the property is a list and shares at least one value with the scope's list. Missing, `null` or `[]` covers nothing.      |
| Deny rule scope                           | Matches unless the property is a non-empty list that shares no value with the deny list. Missing, `null` or `[]` counts as inside. |
| Approval `eligibleApprovers: roles`       | Uses the assignment rule above.                                                                                                    |
| Assignment of a deny rule's `exemptRoles` | Uses the assignment rule above: the rule is lifted where the assignment scope shares a value with the list.                        |
| Limits and approval `threshold`           | Not allowed on a list property: they name `limits` only.                                                                           |

The empty list counts as inside a deny scope on purpose. A failed join or an unmapped column also
gives an empty list, and leaving out a value never escapes a deny rule.

A list that does not overlap gives `scope_mismatch`, as a string outside the scope does. In
`explain()`, `ScopeResult.actual` shows the list. `scopeFilter()` gives `overlaps` and
`not_overlaps` conditions for list properties (see [Scope filters](#scope-filters-scopefilter)).

Cost: `decide()` builds a set of each list once per list and reuses it for every scope check, so
the cost of a decision stays linear in the size of the request plus the scope values that it reads.

## Exempt roles on deny rules (`exemptRoles`)

A deny rule can list `exemptRoles`: a non-empty list of role names that the policy defines
(`policy_invalid` otherwise). The rule does not apply to a subject that holds one of these roles
with an assignment whose scope covers the resource. The role name alone is not enough: an
assignment for one part of the resources lifts the rule only there. An exemption grants nothing.
The request still needs a grant, the agent grant, the approval and the separation of duties.

- Repeated names are allowed. `compilePolicy()` uses each name once; the policy document and its
  digest keep the list as written.
- When an agent acts, the exemption reads the principal's assignments. To keep agents out, add a
  deny rule with `subjectTypes: ["agent"]` and no `exemptRoles`.
- Approvers use the same rule. An approver whose exempt assignment does not cover the resource is
  rejected with `approver_denied_by_rule`. An exempt role does not make an approver eligible.
- `explain()`: a `deny_rule` step of a rule with `exemptRoles` has the field `exemptedBy`: the
  exempt role that lifted the rule, or `null`. A step of a rule without `exemptRoles` has no
  `exemptedBy` field, so a policy without `exemptRoles` gives the same output as before the key
  existed.
- `scopeFilter()`: the cover of each exempt assignment is one more way out of the rule, next to the
  escapes of its scope (see [Scope filters](#scope-filters-scopefilter)).

On a [list property](#list-properties-listscopes), an exempt assignment covers a resource whose
list shares at least one value with the assignment scope, as a grant scope does. A missing
property, `null` or `[]` is not covered. In `scopeFilter()`, the cover of an exempt assignment on a
list property is an `overlaps` condition, and on any other property an `in` condition.

```ts
// catalogue: document: { scopes: ["release"], listScopes: ["audience"] }
// deny rule: { scope: { kind: "match", properties: { release: ["draft"] } }, exemptRoles: ["preview"] }
// subject.roles: [..., { role: "preview", scope: { kind: "match", properties: { audience: ["g1"] } } }]
// decide(): allow on { release: "draft", audience: ["g2", "g1"] }, denied_by_rule on ["g3"] and []
// scopeFilter() for read: [[{ property: "audience", kind: "overlaps", values: ["g1"] }],
//                          [{ property: "release", kind: "not_in", values: ["draft"] }]]
```

## Size bounds

Before validation, every input is copied through a size guard (`src/bounds.ts`). Input
that is not plain data (objects other than plain objects and arrays, hidden keys, holes; see the
threat model in the README for the one gap) is
unusable as a whole and gives a deny. Getters and setters count as not plain data; the guard reads
data properties only, so no caller code runs during the copy. On Node, a proxy is also unusable. In
a runtime without `process`, a proxy cannot be detected: the guard copies it like a plain object,
its traps run during that read, and validation runs on the copy. `evaluateApprovals` reads a proxy
input more than once there (the early approval count and request check, then the full copy), so
the early checks can see a smaller input than the copy. The full copy still enforces the approval
input bounds, so this costs work up to those bounds, never access. A proxy around a large typed
array (or another object with many keys) is also listed key by key before the size bound refuses
it: about 7.9 s of CPU and 2.1 GB for a 1e7-element array behind a proxy with no traps, where Node
refuses it at once. Only a caller that builds such an object in its own process can cause this;
JSON input cannot. There, a `Map`, `Set`, `Date` or other built-in of a kind that only a check
that throws could identify, with a swapped prototype, also copies as its own keys, and as `{}` if
it has none; Node refuses it (see the README threat model). An error is identified there only
where the runtime has `Error.isError`. A swapped typed array or boxed string is refused before
its keys are read, on both paths, so its size costs nothing.
The guard stays in front of every validator. Every input (requests, policy documents, approval
inputs and stored decision records) uses permitkit's own validators, which check every item of a
list, also of a list longer than its limit; the guard bounds that work.
Requests: depth 24, 20,000 values, 1,000 items per array or object, 4,096
characters per string. Audit records: 300,000 values, and the request inside meets the request
bounds. Policies: depth 24, 500,000 values, 10,000 items, 4,096 characters.

`evaluateApprovals` checks its options, then bounds its cost before it reads the input, in this
order:

1. At most 20 approvals (`too_many_approvals`). The count is read from the array length, without
   reading any approval. The largest rule needs 10 approvers.
2. The request meets the request bounds (`input_too_large`).
3. The whole input: 100,000 values, depth 24, 1,000 items per array, 4,096 characters per string
   (`input_too_large`).

The work after that is linear in the number of approvals: at most one decision per approval, and
at most one verifier call per approval.

## Timestamps

Every timestamp must lie between `0000-01-01T00:00:00Z` and `9999-12-31T23:59:59.999Z` as an
instant, after its offset is applied. Inside this range the UTC form has a four-digit year, so a
normalized time is again a valid timestamp. A request time (`context.now`, and `now` of
`evaluateApprovals`) must be at most `9999-11-30T23:59:59.999Z`, 31 days before the end, so that
`approval.expiresAt` after the longest approval window is still a valid timestamp.

## Digests

The request digest has the format tag `permitkit.request/2`. It covers the agent grant entries,
including their `scope` and `limits` in the schema 2 shape, so digests from the earlier format do
not match. A list property goes into the digest with its values sorted by code unit and without
repeats, so the same set of values in another order gives the same digest. The decision and the
record keep the list as passed. A request without a list has the same digest as before list
properties existed. Audit records have the format tag `permitkit.decision/2`; a record with another tag is
`not_replayable`.

## Plain-data path (`plainDataRuntime`)

`plainDataRuntime` is `"node"` or `"portable"`: the way permitkit tells plain data from objects
that only look plain, chosen once when the package loads (see the threat model in the README).
`"node"` means `process.getBuiltinModule("node:util")` gave a working `util.types`: proxies are
refused, and so is every built-in that `util.types` identifies by its engine slots, also with a
swapped prototype. `"portable"` means the package found no such `util.types` and uses the
checks that work without it, which do not detect a proxy. permitkit switches to the portable path
without an error or a log line. If your service needs the Node checks, assert the value at boot:

```ts
import { plainDataRuntime } from "permitkit";

if (plainDataRuntime !== "node") throw new Error("permitkit runs without node:util checks");
```

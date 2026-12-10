# Enforcement inside the database

Status: design note. Options A and B are not built. The section
[Scope filters in list queries](#scope-filters-in-list-queries) describes `scopeFilter()`, which is
built.

## Problem

An application that uses permitkit decides in its own process. The database then stores what the
application writes. A common gap: the table for approvals accepts a requester id and an approver
id as plain arguments from the caller. Any code path with write access can then record an
approval by any two ids, also two ids for the same person, and no rule in the database stops it.

permitkit makes the decision deterministic and records it with a policy digest and a request
digest. The open question is what the database itself should check, so that an application bug
or a second code path cannot bypass the decision.

## Option A: the database checks the invariants of a recorded decision

The application evaluates with permitkit as now. The database enforces the invariants that do not
need the policy, through functions that are the only write path for the runtime role.

- Tables: `authz_request` (request digest, requester id, permission, resource, policy version,
  policy digest, required approver count, window end, executed at), `authz_approval` (request
  digest, approver id, approved at, proof reference).
- The runtime role has no `INSERT` or `UPDATE` grant on these tables. It calls
  `SECURITY DEFINER` functions: `authz_record_request(...)`, `authz_approve(request_digest)`,
  `authz_execute(request_digest)`.
- `authz_approve` takes the approver id from the transaction's authenticated context (for
  example `current_setting('app.principal_id')`, set by the authentication layer per
  transaction), never from an argument. It rejects the requester, every agent id in the
  requester's actor chain, a second approval by the same id, and an approval after the window
  end. It sets `approved_at` from the database clock. It rejects approvals from a session in which
  an agent acts, unless the approval carries a verified user-presence proof.
- `authz_execute` runs in the transaction that performs the action. It checks the count of
  distinct approvers, the window, and that `executed_at` is null, then sets it. This gives single
  use, which permitkit cannot give.
- Constraints back this up: a unique index on (request digest, approver id), a check that the
  approver id differs from the requester id.

Gains: small SQL surface; no second policy engine; closes the "two caller-supplied ids" gap and
adds single use. The database also holds the digests, so an audit can join a logged decision to
its approvals.

Limits: the database trusts the application for roles, scopes, limits and agent grants. It cannot
verify an approval proof such as a WebAuthn assertion without an extension; it stores a reference
to the verification result. A fully compromised application process can still set the session
context.

## Option B: the database evaluates the policy

The policy document is loaded into tables per version, and a PL/pgSQL function
`authz_decide(principal, action, resource, now)` reimplements the decision. Triggers on the
protected tables call it before a write.

Gains: an application logic bug in the decision path cannot write a row that the policy does not
allow; the database reads role assignments from its own tables.

Limits: a second implementation of the same rules in another language. Every rule change needs
both engines and a parity test suite over shared vectors. Agent grants, scopes, limits, deny
rules, approval rules and separation of duties all need SQL versions. The principal identity
still comes from the application through the session context, so this option does not protect
against a compromised application either. The cost is much higher than option A.

## Recommendation

1. Build option A first: `SECURITY DEFINER` functions as the only write path, approver taken from
   the authenticated session, distinct and non-requester approvers, window and single use.
2. Keep the policy evaluation in permitkit only. Record its decision and request digest with each
   request row, so an audit can re-evaluate it with `reevaluate()`.
3. Revisit option B only if the threat model requires that a faulty application must not be able
   to authorize a write that the policy does not grant. Even then, prefer a separate authorization
   service with its own database role over a second engine in SQL.
4. If permitkit ships a helper for option A later, it should be a SQL migration template plus a
   small adapter, as a separate entry point, not part of the core.

## Scope filters in list queries

A list view cannot call `decide()` for every row that it might show. `scopeFilter()` turns the
policy, the subject and the context into a filter over resource properties (see "Scope filters"
in [reference.md](reference.md)). The filter admits exactly the rows for which `decide()` gives
`allow`, if the request of the row is within the request bounds and the database compares values
the way permitkit does. This section says how to keep it
that way.

Per result kind:

- `none`: return no rows. Do not run the query.
- `all`: no condition from the filter. The query still selects only rows of the resource type.
- `per_row`: load the candidate rows, call `decide()` for each one, and keep the allowed rows.
- `any`: the OR of the entries in `matches`; each entry is the AND of its conditions. Wrap the OR
  in parentheses when you add your own conditions: `WHERE tenant_id = $1 AND (e1 OR e2)`, with
  each entry in parentheses too. `AND` binds tighter than `OR`, so without them `tenant_id = $1
AND e1 OR e2` reads as `(tenant_id = $1 AND e1) OR e2`, and the rows of `e2` pass for every
  tenant. That admits more than `decide()` and more than your own scoping.
- Any other kind: treat it as `per_row`.

Per condition, in PostgreSQL, with `col` the column of the property and `$n` a bound parameter:

| Condition | SQL                                                      |
| --------- | -------------------------------------------------------- |
| `in`      | `col = ANY($n::text[])`                                  |
| `not_in`  | `col IS NOT NULL AND NOT (col = ANY($n::text[]))`        |
| `range`   | `col >= $min AND col <= $max`, leaving out a `null` side |
| `below`   | `col < $value`                                           |

For a list property (`listScopes` in the catalogue), with `col` a `text[]` column:

| Condition      | SQL                                                |
| -------------- | -------------------------------------------------- |
| `overlaps`     | `col && $n::text[]`                                |
| `not_overlaps` | `cardinality(col) > 0 AND NOT (col && $n::text[])` |

An entry can hold more than one `overlaps` condition on the same column; write each one. A `NULL`
column meets neither condition, and neither does an empty array, as in `decide()`. A `NULL` element
in the array must not occur: `decide()` refuses the row, while `&&` ignores the element. Add
`CHECK (array_position(col, NULL) IS NULL)`. A GIN index on the column serves `&&`. With a join
table instead of an array column, write `overlaps` as
`EXISTS (SELECT 1 FROM doc_audience a WHERE a.doc_id = d.id AND a.value = ANY($n::text[]))`, and
`not_overlaps` as an `EXISTS` for "has a value" plus a `NOT EXISTS` for the values.

Rules:

1. Map property names to columns through a fixed table in code. Never put a property name from
   the filter into the SQL text. If a property has no column in the table, do not apply the
   filter; use `per_row`.
2. Pass every value as a bound parameter. Never build SQL text from values. A query builder that
   escapes values is not enough for property names; see rule 1.
3. Use one function that maps a row to `resource.properties`, both for `decide()` and for the
   column table. If `decide()` sees other values than the database compares, the filter and the
   decision differ.
4. Never cast a column to make a condition fit. An `in` or `not_in` condition on a numeric
   column, or a `range` or `below` condition on a text column, matches no row: write `FALSE`.
   `amount::text = ANY(...)` would admit a row with `amount = 5` for an `in` list `["5"]`, which
   `decide()` denies, because 5 is a number and not a string.
   The extraction that a JSON column needs (`->>` or `->`, see "Mixed types") is not such a
   cast, as long as a type test guards it.
5. Scope properties are text columns, read as strings. Limit and threshold properties are numeric
   columns, read as numbers. SQL `NULL` read as `null` or as a missing property behaves the same
   on both sides: it meets no condition. For a deny rule, permitkit counts a missing value as
   inside the rule, and `NOT (col = ANY(...))` is not true for `NULL`, so such a row is left out
   on both sides.

Traps that make the SQL condition broader than `decide()`:

- Collation. A case-insensitive, accent-insensitive or nondeterministic collation, or a `PAD
SPACE` collation that ignores trailing spaces, makes `=` match strings that permitkit treats
  as different. permitkit compares exact strings. Compare with a binary collation, for example
  `COLLATE "C"` in PostgreSQL or `utf8mb4_bin` in MySQL. Use `text` or `varchar` columns, not
  `citext` (it compares case-insensitively) and not `char(n)` (it ignores trailing spaces): a
  collation does not change either, and both make `in` broader.
- Numbers that are not finite. PostgreSQL sorts `NaN` above every number, so `col >= 0` admits
  it, and float columns can hold `Infinity`. `decide()` refuses both with `invalid_request`. Use a
  column type without them, a check constraint, or add `col <> 'NaN'` and a finite test.
- Precision. A `numeric` value, or a `bigint` above 2^53, can round when the application reads it
  as a JavaScript number. A row just below a bound in SQL can then be at the bound in `decide()`.
  A `real` (float4) column also rounds: the stored value `0.7` is 0.699999988... as a float4, so
  it can be below the bound `0.7` in SQL, while `decide()` sees 0.7 and a threshold of 0.7
  applies. An untyped parameter next to a `real` column is typed `real` by PostgreSQL, so the
  bound itself rounds too. Use `integer` columns, or `bigint` inside 2^53, or `double precision`,
  and give each bound parameter a type, for example `$1::double precision`. Do not use `real`.
  A JSON number in `jsonb` is `numeric`, so the same rule applies to JSON columns.
- Text that is not well-formed. permitkit accepts a lone surrogate in a scope value, and a
  database driver may replace it with U+FFFD before the comparison. Keep scope values well-formed
  Unicode where they enter your system.
- Mixed types. A store without fixed column types (SQLite, a JSON column) can hold a number where
  permitkit expects a string. `NOT IN` then admits the row, while `decide()` counts a non-string
  value as inside the deny rule. Add a type test to every condition, for example
  `typeof(col) = 'text'` in SQLite or `jsonb_typeof(props->'p') = 'string'` in PostgreSQL. A
  `range` or `below` condition on a `jsonb` property needs the test `jsonb_typeof(props->'p') =
'number'` before the cast. Put the cast inside a `CASE`, so that no row is cast before the
  test: `CASE WHEN jsonb_typeof(props->'p') = 'number' THEN (props->>'p')::numeric <
$1::double precision ELSE FALSE END`. Without the test, a string value in the column makes the
  cast fail or the comparison differ from `decide()`.
- Values outside the request bounds. A string of more than 4,096 characters, or a row whose
  properties exceed the request size bounds, gives `invalid_request` in `decide()`. Pass only the
  catalogue's scope and limit properties to `decide()`, and keep those columns inside the bounds.
- Age. A filter holds for one policy digest, one subject with its roles and agent grant, and one
  `context.now`. Build it per request, like a decision; do not cache it across subjects or
  across policy changes.

The filter selects what a list may show. An action on one resource still calls `decide()` for
that resource.

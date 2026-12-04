# 0007. Authority is a set of typed grants, and the scope claim is only its rendering

Status: Accepted

## Context

The specification says a scope "means something only at its audience", that
scopes narrow on every exchange, that the set of reachable targets is fixed
when the tree's root is minted, and that a destructive tool has a scope of
its own. OAuth scopes are strings. Comparing strings across backends invites
confusion: `read` at one backend is not `read` at another.

## Decision

- Inside the product, authority is a `GrantSet`: a set of
  `Grant { backend, scope }` pairs. The Registry maps each pair to the tools
  it covers. Every tool belongs to exactly one scope of its backend, and a
  tool whose effect is destructive is alone in its scope.
- Narrowing is checked on grant sets: the grants requested for a child token
  must be a subset of the parent's. There is no union operation on
  `GrantSet`, so no code path can widen one by accident.
- A root's grant set is the intersection of what the user consented to, what
  the Registry allows the agent, and what the route offers. It is stored in
  the tree's record at the Token Service. The targets it names are the only
  targets the tree can ever reach.
- The `scope` claim in a token is a rendering of the grants that apply at
  that token's audience: local scope names when the audience is a backend,
  and `<backend>/<scope>` names when the audience is an agent that will
  delegate further.
- Nothing parses a scope claim back into grants to decide authority. The
  Token Service reads the tree's record. A receiver checks only that the
  scope it needs is present.

## Consequences

- A scope from one backend can never satisfy a check at another.
- Registry validation rejects a file in which a tool is in two scopes or a
  destructive tool shares a scope, so the property holds for every loaded
  Registry and not only for well-written ones.
- The token is larger for an agent audience with many grants. Tokens live 60
  seconds and name one audience, so the practical bound is the number of
  backends an agent may delegate to.

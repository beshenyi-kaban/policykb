# policykb

A rule-based authorization & policy engine for SWI-Prolog. Combines RBAC, ABAC,
hierarchical roles, time-bound grants, and conditional predicates into a single
queryable knowledge base.

## Features

- Hierarchical roles (with cycle detection)
- Permit / deny rules with explicit precedence (deny-overrides)
- Attribute-based conditions (subject, resource, action, environment)
- Time-bound grants (`valid_from` / `valid_until`)
- Wildcard matching for resources and actions (`"docs/*"`, `"read"`, `"*"`)
- Decision caching with TTL invalidation
- Append-only audit log of decisions
- Policy DSL parser (loadable from `.pol` files)

## Install

```prolog
?- pack_install(policykb).
```

Or as a git checkout:

```prolog
?- use_module(library(policykb)).
```

## Quick start

```prolog
:- use_module(library(policykb)).

:- policykb:add_role(admin, [editor]).
:- policykb:add_role(editor, [viewer]).

:- policykb:permit(role(editor), "docs/*", [read, write]).
:- policykb:deny(  user(alice),  "docs/secret/*", [write]).

?- policykb:authorize(user(alice, [editor]), "docs/secret/plan.md", read).
true.

?- policykb:authorize(user(alice, [editor]), "docs/secret/plan.md", write).
false.
```

## Layout

| File | Purpose |
|------|---------|
| `prolog/policykb.pl`             | Public API / orchestration |
| `prolog/policykb/roles.pl`       | Role hierarchy & expansion |
| `prolog/policykb/rules.pl`       | Permit/deny rule store |
| `prolog/policykb/conditions.pl`  | ABAC condition evaluator |
| `prolog/policykb/cache.pl`       | Decision cache |
| `prolog/policykb/audit.pl`       | Audit logging |
| `prolog/policykb/parser.pl`      | `.pol` DSL parser |

## License

MIT

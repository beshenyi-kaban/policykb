:- module(policykb, [
    add_role/2,
    permit/3, permit/4,
    deny/3,   deny/4,
    authorize/3,
    authorize/4,
    explain/4,
    reset_kb/0
]).

/** <module> policykb -- rule-based authorization engine

Top-level orchestration. Accepts a Subject (a `user(Id)` or
`user(Id, Roles)` term), a Resource (atom or string), and an Action
(atom). Returns true iff the policy permits the action.

Decision algorithm (deny-overrides):

  1. Expand the subject's roles transitively.
  2. Collect all permit rules whose subject pattern matches.
  3. Collect all deny  rules whose subject pattern matches.
  4. If any deny rule matches the (resource, action, env), deny.
  5. Otherwise, if any permit rule matches, permit.
  6. Otherwise, deny (default deny).

Decisions are cached for `?- policykb_cache:ttl/1` seconds.
*/

:- use_module(policykb/roles).
:- use_module(policykb/rules).
:- use_module(policykb/conditions).
:- use_module(policykb/cache).
:- use_module(policykb/audit).

%! reset_kb is det.
%  Clear all rules, roles, and cached decisions. Useful for tests.
reset_kb :-
    rules:clear_rules,
    roles:clear_roles,
    cache:clear_cache.

%! add_role(+Role, +Parents) is det.
add_role(Role, Parents) :-
    roles:add_role(Role, Parents).

%! permit(+Subject, +Resource, +Actions) is det.
permit(Subject, Resource, Actions) :-
    rules:add_permit(Subject, Resource, Actions, []).

permit(Subject, Resource, Actions, Conditions) :-
    rules:add_permit(Subject, Resource, Actions, Conditions).

deny(Subject, Resource, Actions) :-
    rules:add_deny(Subject, Resource, Actions, []).

deny(Subject, Resource, Actions, Conditions) :-
    rules:add_deny(Subject, Resource, Actions, Conditions).

%! authorize(+Subject, +Resource, +Action) is semidet.
authorize(Subject, Resource, Action) :-
    authorize(Subject, Resource, Action, _{}).

%! authorize(+Subject, +Resource, +Action, +Env) is semidet.
%  Env is a dict of attributes (time, ip, mfa, ...) used by ABAC
%  conditions. Returns true iff permitted.
authorize(Subject, Resource, Action, Env) :-
    cache:lookup(Subject, Resource, Action, Decision),
    !,
    Decision == permit.
authorize(Subject, Resource, Action, Env) :-
    decide(Subject, Resource, Action, Env, Decision),
    cache:store(Subject, Resource, Action, Decision),
    audit:log(Subject, Resource, Action, Decision),
    Decision == permit.

decide(Subject, Resource, Action, Env, Decision) :-
    expand_subject(Subject, Expanded),
    (   matching_permit(Expanded, Resource, Action, Env)
    ->  (   matching_deny(Expanded, Resource, Action, Env)
        ->  Decision = deny
        ;   Decision = permit
        )
    ;   Decision = deny
    ).

% expand_subject/2: a user(Id, Roles) term is expanded so that all
% inherited roles are visible to the rule matcher. A bare user(Id)
% has no roles.
expand_subject(user(Id), user(Id, [])) :- !.
expand_subject(user(Id, Roles), user(Id, Expanded)) :-
    roles:expand_roles(Roles, Expanded).
expand_subject(role(R), role(R)).

matching_permit(Subject, Resource, Action, Env) :-
    rules:permit_rule(Pattern, RPattern, Actions, Conds),
    rules:subject_matches(Pattern, Subject),
    rules:resource_matches(RPattern, Resource),
    member(Action, Actions),
    conditions:eval_all(Conds, Subject, Resource, Action, Env).

matching_deny(Subject, Resource, Action, Env) :-
    rules:deny_rule(Pattern, RPattern, Actions, Conds),
    rules:subject_matches(Pattern, Subject),
    rules:resource_matches(RPattern, Resource),
    member(Action, Actions),
    conditions:eval_all(Conds, Subject, Resource, Action, Env).

%! explain(+Subject, +Resource, +Action, -Trace) is det.
%  Returns a list of matched rules and the final decision. Useful
%  for debugging and for surfacing "why was I denied?" in UIs.
explain(Subject, Resource, Action, trace(Decision, Permits, Denies)) :-
    expand_subject(Subject, Expanded),
    findall(p(P,R,A), (
        rules:permit_rule(P, R, As, _),
        rules:subject_matches(P, Expanded),
        rules:resource_matches(R, Resource),
        memberchk(Action, As),
        A = Action
    ), Permits),
    findall(d(P,R,A), (
        rules:deny_rule(P, R, As, _),
        rules:subject_matches(P, Expanded),
        rules:resource_matches(R, Resource),
        memberchk(Action, As),
        A = Action
    ), Denies),
    decide(Subject, Resource, Action, _{}, Decision).

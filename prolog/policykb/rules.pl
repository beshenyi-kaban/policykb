:- module(policykb_rules, [
    add_permit/4, add_deny/4,
    permit_rule/4, deny_rule/4,
    subject_matches/2,
    resource_matches/2,
    clear_rules/0
]).

:- use_module(roles).

/** <module> Rule store

Rules are facts of the form

    permit_rule(SubjectPattern, ResourcePattern, Actions, Conditions)
    deny_rule(  SubjectPattern, ResourcePattern, Actions, Conditions)

Subject patterns:
    user(Id)            -- match a specific user id
    user(Id, _)         -- match a specific user (roles ignored)
    role(R)             -- match any subject holding role R
    any                 -- match anything

Resource patterns are strings supporting `*` as a wildcard segment,
e.g. `"docs/*"`, `"docs/*\/draft"`, `"*"`.
*/

:- dynamic permit_rule/4.
:- dynamic deny_rule/4.

add_permit(Subject, Resource, Actions, Conditions) :-
    assertz(permit_rule(Subject, Resource, Actions, Conditions)).

add_deny(Subject, Resource, Actions, Conditions) :-
    assertz(deny_rule(Subject, Resource, Actions, Conditions)).

clear_rules :-
    retractall(permit_rule(_,_,_,_)),
    retractall(deny_rule(_,_,_,_)).

%! subject_matches(+Pattern, +Subject) is semidet.
subject_matches(any, _) :- !.
subject_matches(user(Id), user(Id, _)) :- !.
subject_matches(user(Id), user(Id))    :- !.
subject_matches(user(Id, _), user(Id, _)) :- !.
subject_matches(role(R), user(_, Roles)) :-
    member(R, Roles).
subject_matches(role(R), role(R)).

%! resource_matches(+Pattern, +Resource) is semidet.
%  Pattern is a string with `*` matching any sequence (including `/`).
%  Performs a left-anchored match.
resource_matches(Pattern, Resource) :-
    to_string(Pattern, P),
    to_string(Resource, R),
    glob_match(P, R).

to_string(X, S) :- string(X), !, S = X.
to_string(X, S) :- atom(X), !, atom_string(X, S).
to_string(X, S) :- format(string(S), "~w", [X]).

% glob_match/2: very small glob matcher.
% A '*' in the pattern matches the longest run of characters that
% still allows the remainder to match.
glob_match(P, R) :-
    string_chars(P, Pc),
    string_chars(R, Rc),
    gm(Pc, Rc).

gm([], []).
gm([*|Ps], Rs) :-
    !,
    % Greedy: try to match as much as possible first.
    append(_, Rest, Rs),
    gm(Ps, Rest).
gm([C|Ps], [C|Rs]) :-
    gm(Ps, Rs).

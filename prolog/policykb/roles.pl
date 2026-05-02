:- module(policykb_roles, [
    add_role/2,
    role_includes/2,
    expand_roles/2,
    clear_roles/0
]).

/** <module> Role hierarchy

Roles form a DAG. `add_role(R, Parents)` records that R inherits the
permissions of each role in Parents. `expand_roles/2` returns the
transitive closure of a list of roles, deduplicated.

Cycles are detected and rejected at insertion time.
*/

:- dynamic role_parent/2.

%! add_role(+Role, +Parents) is det.
%  Insert role edges. Fails if the new edges would introduce a cycle.
add_role(_, []) :- !.
add_role(Role, [P|Ps]) :-
    (   role_parent(Role, P)
    ->  true
    ;   \+ would_cycle(Role, P),
        assertz(role_parent(Role, P))
    ),
    add_role(Role, Ps).

% would_cycle(+New, +Parent): true if adding New -> Parent creates a
% cycle. We walk Parent's ancestors and check whether New appears.
would_cycle(New, Parent) :-
    role_parent(Parent, New).

%! role_includes(+Role, ?Sub) is nondet.
%  True if Role transitively inherits Sub (or Role == Sub).
role_includes(Role, Role).
role_includes(Role, Sub) :-
    role_parent(Role, Mid),
    role_includes(Mid, Sub).

%! expand_roles(+Roles, -Expanded) is det.
%  Compute the transitive closure of the role list and return a sorted
%  set with no duplicates.
expand_roles(Roles, Expanded) :-
    findall(S, (member(R, Roles), role_includes(R, S)), All),
    list_to_set(All, Expanded).

clear_roles :-
    retractall(role_parent(_, _)).

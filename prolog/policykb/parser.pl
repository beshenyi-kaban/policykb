:- module(policykb_parser, [
    load_policy_file/1,
    parse_policy/2
]).

:- use_module(rules).
:- use_module(roles).

/** <module> Policy DSL parser

A `.pol` file is a sequence of statements terminated by `.`. The
grammar is intentionally close to Prolog so that it can be read with
`read_term/2`. Supported statements:

    role(child, [parent1, parent2]).
    permit(Subject, Resource, Actions).
    permit(Subject, Resource, Actions, Conditions).
    deny(Subject, Resource, Actions).
    deny(Subject, Resource, Actions, Conditions).

Comments (`%`) are stripped by the reader.
*/

%! load_policy_file(+Path) is det.
load_policy_file(Path) :-
    setup_call_cleanup(
        open(Path, read, Stream, [encoding(utf8)]),
        load_stream(Stream),
        close(Stream)
    ).

load_stream(Stream) :-
    read_term(Stream, Term, []),
    (   Term == end_of_file
    ->  true
    ;   apply_statement(Term),
        load_stream(Stream)
    ).

%! parse_policy(+String, -Statements) is det.
%  Parse a policy string into a list of statement terms without
%  applying them.
parse_policy(String, Statements) :-
    string_to_atom(String, A),
    atom_to_term(A, T, _),
    (   T = (Head, Tail)
    ->  Statements = [Head | TailList],
        parse_policy_tail(Tail, TailList)
    ;   Statements = [T]
    ).

parse_policy_tail((H, T), [H|Rest]) :- !,
    parse_policy_tail(T, Rest).
parse_policy_tail(T, [T]).

apply_statement(role(Child, Parents)) :- !,
    roles:add_role(Child, Parents).
apply_statement(permit(S, R, A)) :- !,
    rules:add_permit(S, R, A, []).
apply_statement(permit(S, R, A, C)) :- !,
    rules:add_permit(S, R, A, C).
apply_statement(deny(S, R, A)) :- !,
    rules:add_deny(S, R, A, []).
apply_statement(deny(S, R, A, C)) :- !,
    rules:add_deny(S, R, A, C).
apply_statement(Other) :-
    print_message(warning, policykb(unknown_statement(Other))).

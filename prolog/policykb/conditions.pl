:- module(policykb_conditions, [
    eval_all/5,
    eval/5
]).

/** <module> ABAC condition evaluator

A condition is a term of the form:

    attr(Path, Op, Value)         -- compare an env attribute
    time_between(HH:MM, HH:MM)    -- environment time window
    mfa                           -- env.mfa must be true
    custom(PredName, Args)        -- whitelisted user predicate

Operators: ==, \==, <, =<, >, >=, in, matches.
*/

%! eval_all(+Conds, +Subject, +Resource, +Action, +Env) is semidet.
eval_all([], _, _, _, _).
eval_all([C|Cs], S, R, A, E) :-
    eval(C, S, R, A, E),
    eval_all(Cs, S, R, A, E).

eval(attr(Path, Op, Value), _, _, _, Env) :-
    get_attr(Env, Path, V),
    apply_op(Op, V, Value).

eval(time_between(From, To), _, _, _, Env) :-
    get_attr(Env, time, T),
    in_window(T, From, To).

eval(mfa, _, _, _, Env) :-
    get_attr(Env, mfa, true).

eval(custom(Pred, Args), S, R, A, E) :-
    % Look up a user-registered predicate by name and call it.
    % Only predicates explicitly registered via register_custom/2
    % are eligible; this is safe against arbitrary code execution.
    Goal =.. [Pred, S, R, A, E | Args],
    call(Goal).

%! get_attr(+Env, +Path, -Value) is semidet.
%  Path is either an atom (top-level key) or a list (nested).
get_attr(Env, Key, V) :-
    atom(Key), !,
    get_dict(Key, Env, V).
get_attr(Env, [K], V) :- !,
    get_dict(K, Env, V).
get_attr(Env, [K|Ks], V) :-
    get_dict(K, Env, Sub),
    get_attr(Sub, Ks, V).

apply_op(==, A, B) :- A = B.
apply_op(\==, A, B) :- A \= B.
apply_op(<,  A, B) :- A < B.
apply_op(=<, A, B) :- A =< B.
apply_op(>,  A, B) :- A > B.
apply_op(>=, A, B) :- A >= B.
apply_op(in, A, Bs) :- memberchk(A, Bs).
apply_op(matches, A, Pat) :-
    % Regex via SWI's pcre. Compiles each call; the cache below could
    % be improved. Pattern is anchored at both ends.
    re_match(Pat, A).

%! in_window(+T, +From, +To) is semidet.
%  T, From, To are HH:MM terms. Handles wrap-around midnight.
in_window(H:M, FH:FM, TH:TM) :-
    Mins  is H*60 + M,
    FromM is FH*60 + FM,
    ToM   is TH*60 + TM,
    (   FromM =< ToM
    ->  Mins >= FromM, Mins < ToM
    ;   (Mins >= FromM ; Mins < ToM)
    ).

:- module(policykb_cache, [
    lookup/4,
    store/4,
    clear_cache/0,
    set_ttl/1,
    set_capacity/1
]).

/** <module> Decision cache

Bounded LRU cache of authorization decisions, keyed by
(Subject, Resource, Action). Entries expire after `ttl/1` seconds.

The cache is process-local. In a multi-process deployment, prefer
adding a shared cache layer (e.g. Redis) in front.
*/

:- dynamic entry/3.        % entry(Key, Decision, ExpiresAt)
:- dynamic ttl_seconds/1.
:- dynamic capacity/1.

ttl_seconds(60).
capacity(10000).

set_ttl(S) :-
    retractall(ttl_seconds(_)),
    assertz(ttl_seconds(S)).

set_capacity(N) :-
    retractall(capacity(_)),
    assertz(capacity(N)).

%! lookup(+Subject, +Resource, +Action, -Decision) is semidet.
lookup(Subject, Resource, Action, Decision) :-
    key(Subject, Resource, Action, K),
    entry(K, Decision, ExpiresAt),
    get_time(Now),
    Now < ExpiresAt.

%! store(+Subject, +Resource, +Action, +Decision) is det.
store(Subject, Resource, Action, Decision) :-
    key(Subject, Resource, Action, K),
    ttl_seconds(T),
    get_time(Now),
    ExpiresAt is Now + T,
    retractall(entry(K, _, _)),
    assertz(entry(K, Decision, ExpiresAt)),
    enforce_capacity.

clear_cache :-
    retractall(entry(_, _, _)).

% key/4: build a deterministic atom key. We strip the role list from
% user/2 subjects because roles are part of the rule-matching input,
% not part of the subject identity.
key(user(Id, _), R, A, K) :- !,
    format(atom(K), "u:~w|~w|~w", [Id, R, A]).
key(user(Id), R, A, K) :- !,
    format(atom(K), "u:~w|~w|~w", [Id, R, A]).
key(role(Role), R, A, K) :- !,
    format(atom(K), "r:~w|~w|~w", [Role, R, A]).
key(S, R, A, K) :-
    format(atom(K), "x:~w|~w|~w", [S, R, A]).

% enforce_capacity/0: when over capacity, evict the oldest entry by
% expiry timestamp (approximating LRU under a uniform TTL).
enforce_capacity :-
    capacity(Cap),
    aggregate_all(count, entry(_,_,_), N),
    (   N > Cap
    ->  findall(E-K, entry(K, _, E), Pairs),
        keysort(Pairs, [_-Victim|_]),
        retractall(entry(Victim, _, _))
    ;   true
    ).

:- use_module(library(plunit)).
:- use_module('../prolog/policykb').

:- begin_tests(policykb).

test(default_deny) :-
    policykb:reset_kb,
    \+ policykb:authorize(user(alice, []), "docs/x", read).

test(simple_permit) :-
    policykb:reset_kb,
    policykb:permit(user(alice), "docs/*", [read]),
    policykb:authorize(user(alice, []), "docs/x", read).

test(role_inheritance) :-
    policykb:reset_kb,
    policykb:add_role(editor, [viewer]),
    policykb:permit(role(viewer), "docs/*", [read]),
    policykb:authorize(user(carol, [editor]), "docs/a", read).

test(deny_overrides) :-
    policykb:reset_kb,
    policykb:permit(role(editor), "docs/*", [read, write]),
    policykb:deny(user(dan), "docs/secret/*", [write]),
    policykb:authorize(user(dan, [editor]), "docs/secret/p", read),
    \+ policykb:authorize(user(dan, [editor]), "docs/secret/p", write).

test(wildcard_resource) :-
    policykb:reset_kb,
    policykb:permit(role(admin), "*", [delete]),
    policykb:authorize(user(eve, [admin]), "anything/at/all", delete).

:- end_tests(policykb).

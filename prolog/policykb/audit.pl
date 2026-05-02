:- module(policykb_audit, [
    log/4,
    set_audit_file/1,
    disable_audit/0
]).

/** <module> Audit log

Append-only JSON-lines log of authorization decisions. Writes are
flushed on each call so that decisions are durable even if the host
process crashes.

If no audit file is configured, decisions are logged via
`debug(policykb_audit, ...)` only.
*/

:- dynamic audit_file/1.

set_audit_file(Path) :-
    retractall(audit_file(_)),
    assertz(audit_file(Path)).

disable_audit :-
    retractall(audit_file(_)).

%! log(+Subject, +Resource, +Action, +Decision) is det.
log(Subject, Resource, Action, Decision) :-
    catch(
        do_log(Subject, Resource, Action, Decision),
        _,
        true
    ).

do_log(Subject, Resource, Action, Decision) :-
    get_time(Now),
    format_time(string(TS), "%FT%T%z", Now),
    (   audit_file(Path)
    ->  setup_call_cleanup(
            open(Path, append, Stream, [encoding(utf8)]),
            write_record(Stream, TS, Subject, Resource, Action, Decision),
            close(Stream)
        )
    ;   debug(policykb_audit,
              "~w subject=~w resource=~w action=~w decision=~w",
              [TS, Subject, Resource, Action, Decision])
    ).

write_record(Stream, TS, Subject, Resource, Action, Decision) :-
    format(Stream,
        "{\"ts\":\"~w\",\"subject\":\"~w\",\"resource\":\"~w\",\"action\":\"~w\",\"decision\":\"~w\"}~n",
        [TS, Subject, Resource, Action, Decision]),
    flush_output(Stream).

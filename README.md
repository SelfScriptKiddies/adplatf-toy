# adplatf-toy

A public repository of stdlib-only services, checkers and sploits for attack-defense
CTF competitions, tested in-process.

## Layout

```
services/<name>/app.py   the HTTP service (stdlib http.server + SQLite)
checkers/_lib/__init__.py shared checker helpers
checkers/<name>/checker.py  the checker for one service
sploits/<name>/sploit.py    the sploit for one service
tests/support.py         in-process test rig (servers, attack data)
tests/test_<name>.py     the unit tests of each service
```

## How to run the tests

```
python3 -m unittest discover -s tests -p 'test_*.py'
```

The tests start each service on a free local port, run the checker and sploit as
subprocesses and stop every server when a test ends.

## Checker command line

```
python3 checkers/<name>/checker.py <check|push|pull> <redis host> <redis password> <team address> [<flag>]
```

The checker prints exactly one JSON object `{"status", "output", "attackData"}` to
stdout and exits 0 whatever the status. The checker reaches the service at the team
address given as the third argument of its command line; the port comes from the
environment: `ADPLATF_SERVICE_PORT` (default `18001`), so the tests can point the
checker at a free port.

## Sploit command line

```
python3 sploits/<name>/sploit.py <victim address> [--port N]
```

The sploit reads `ATTACK_DATA_URL` (default `http://127.0.0.1:8083/attack_data`), a
JSON body of the shape `{service: {team address: [record, ...]}}`, uses the records
of the victim address and prints one flag per line. It exits 0 when it printed at
least one flag, else 1.

## The service `notes`

A small notes service: a user registers, signs in and creates records. The
vulnerability is that the read path checks the session but never the owner, so any
signed-in user can read every record. The checker pushes the flag as a record under
the user of the flag, pulls it back to verify it survived, and the sploit registers
a user of its own with a random name and password, signs in with it and reads every
record of the victim through the missing owner check.
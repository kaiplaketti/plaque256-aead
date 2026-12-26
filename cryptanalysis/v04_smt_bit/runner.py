"""Hard-timeout SAT queries (PREREG.md section 0).  SPDX-License-Identifier: MIT

PySAT's interrupt does not stop CaDiCaL 1.9.5 and is not implemented for
Kissat, so every query runs in a forked child that is killed at the time
limit.  Each query is solved from scratch (no incremental state).
"""
import multiprocessing as mp
import time

CTX = mp.get_context("fork")


def _child(conn, clauses, units, solver, want):
    from pysat.solvers import Solver
    with Solver(name=solver, bootstrap_with=clauses) as s:
        for u in units:
            s.add_clause([u])
        ok = s.solve()
        if ok:
            m = s.get_model()
            ws = set(want)
            conn.send(("SAT", [l for l in m if abs(l) in ws]))
        else:
            conn.send(("UNSAT", None))
    conn.close()


def solve(clauses, units, timeout, solver="cadical195", want=()):
    """Returns (status, true-literal set restricted to `want`, seconds)."""
    a, b = CTX.Pipe(duplex=False)
    p = CTX.Process(target=_child, args=(b, clauses, units, solver, list(want)))
    t0 = time.time()
    p.start()
    b.close()
    res = None
    if a.poll(timeout):
        try:
            res = a.recv()
        except EOFError:
            res = ("ERROR", None)
    p.kill()
    p.join()
    dt = time.time() - t0
    if res is None:
        return "TIMEOUT", None, dt
    st, lits = res
    return st, (set(l for l in lits if l > 0) if lits is not None else None), dt

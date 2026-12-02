#!/usr/bin/env python3
# Summarize one dqvn test binary's strace: for each spawned child, show the pipe
# creation fd pair, the parent's close of each end, whether those closes happen
# before the child's first write, and how the child died.
#
# Usage: dqvn-pipe-trace.py /tmp/dqvn.strace
#
# Expects the trace made with:
#   strace -f -o /tmp/dqvn.strace -e trace=pipe2,dup2,close,write,exit_group \
#     -e signal=SIGPIPE out/debug-linux/dqvn-client-test "<one test name>"

import re
import sys

LINE = re.compile(r"^(?P<pid>\d+)\s+(?P<body>.*)$")
PIPE2 = re.compile(r"pipe2\((?:\[(?P<a>-?\d+), (?P<b>-?\d+)\]|<>)?(?:, (?P<flags>[^)]*))?\)\s*=\s*(?P<r>-?\d+)")
DUP2 = re.compile(r"dup2\((?P<from>-?\d+), (?P<to>-?\d+)\)\s*=\s*(?P<r>-?\d+)")
CLOSE = re.compile(r"close\((?P<fd>-?\d+)\)\s*=\s*(?P<r>-?\d+)")
WRITE = re.compile(r"write\((?P<fd>-?\d+), .*,\s*(?P<n>\d+)(?:\s*<unfinished \.\.\.>|\)\s*=\s*(?P<r>-?\d+))?\s*$")

def main():
    path = sys.argv[1]
    pipes = []          # (creator_pid, read_fd, write_fd, line_no)
    parent_of = {}      # read_fd -> creator pid
    dup_into = []       # (pid, from_fd, to_fd, line_no)
    closes = []         # (pid, fd, line_no)
    first_write = {}    # pid -> (fd, line_no)
    deaths = {}         # pid -> line_no / description
    order = {}
    lineno = 0
    with open(path, errors="replace") as f:
        for raw in f:
            lineno += 1
            m = LINE.match(raw.rstrip("\n"))
            if not m:
                continue
            pid = int(m.group("pid"))
            body = m.group("body")
            order.setdefault(pid, lineno)

            mp = PIPE2.search(body)
            if mp and mp.group("r") == "0" and mp.group("a") is not None:
                pipes.append((pid, int(mp.group("a")), int(mp.group("b")), lineno))
                parent_of[int(mp.group("a"))] = pid
                continue
            md = DUP2.search(body)
            if md:
                dup_into.append((pid, int(md.group("from")), int(md.group("to")), lineno))
                continue
            mc = CLOSE.search(body)
            if mc:
                closes.append((pid, int(mc.group("fd")), lineno))
                continue
            mw = WRITE.search(body)
            if mw and pid not in first_write:
                first_write[pid] = (int(mw.group("fd")), lineno)
                continue
            if "killed by SIGPIPE" in body:
                deaths[pid] = ("killed by SIGPIPE", lineno)
            elif "exited with" in body:
                deaths[pid] = (body.strip(), lineno)

    creator = sorted(order.items(), key=lambda kv: kv[1])
    if not creator:
        print("no processes seen in trace")
        return
    main_pid = creator[0][0]
    print(f"main process (test binary): {main_pid}")

    # Pipes created by the test binary, as (read, write) pairs, in order.  The
    # harness creates exactly three per spawned client: boost's own status pipe
    # (r,w) then one per captured stream.  A pair whose ends are both closed
    # before the child writes is the failure signature.
    own = [(r, w, ln) for (c, r, w, ln) in pipes if c == main_pid]
    print(f"test-binary pipes created: {len(own)}")
    for (r, w, ln) in own[:12]:
        print(f"  pipe2({r},{w}) at line {ln}")
    print()

    # One section per spawned child, deduplicated: a child is identified by the
    # pipe write ends it inherited as stdout/stderr.
    children = [p for p, _ in creator if p != main_pid]
    for child in children:
        # Which pipe did this child get as stdout/stderr?
        dups = [d for d in dup_into if d[0] == child]
        out_src = next((d[1] for d in dups if d[2] == 1), None)
        err_src = next((d[1] for d in dups if d[2] == 2), None)
        fw = first_write.get(child)
        death = deaths.get(child, ("(no exit seen)", None))
        print(f"child {child}:")
        print(f"  dup2 -> stdout from fd {out_src}, stderr from fd {err_src}")
        if fw:
            fd, when = fw
            print(f"  first write on fd {fd} at line {when}")
        print(f"  death: {death[0]} (line {death[1]})")
        # The child inherits the pipe's WRITE end as its stdout/stderr.  The
        # read end is what must stay open in the parent for the child's writes
        # to land, so check the parent's close of the read end of that pipe.
        # Every cycle reuses fd numbers, so only the first close of each is
        # meaningful for this child.
        for src, label in ((out_src, "stdout"), (err_src, "stderr")):
            if src is None:
                continue
            read_end = None
            for (cpid, r, w, _ln) in pipes:
                if cpid == main_pid and w == src:
                    read_end = r
                    break
            if read_end is None:
                print(f"  child's {label} fd {src} is not a pipe write end seen here")
                continue
            first = None
            for (cpid, cfd, when) in closes:
                if cpid == main_pid and cfd == read_end:
                    first = when
                    break
            if first is None:
                print(f"  parent never closed read end {read_end} [{label}]")
                continue
            marker = ""
            if death[1] is not None:
                marker = " BEFORE child death" if first < death[1] else " after child death"
            print(f"  parent closed read end {read_end} [{label}] at line {first}{marker}")
        print()

if __name__ == "__main__":
    main()
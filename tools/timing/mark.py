"""For gdb, with a program that Valgrind has stopped at its start: marks what the program reads from standard input as
undefined, then lets it run. check.py uses it."""

import re

import gdb


def register(name):
    return int(gdb.parse_and_eval(f"${name}")) & 2**64 - 1


def go():
    """Runs to the next stop at a caught system call, and gives the number of its catchpoint."""
    gdb.execute("continue", to_string=True)
    stop = re.search(r"stopped at breakpoint (\d+)", gdb.execute("info program", to_string=True))
    if not stop:
        raise gdb.GdbError("the program stopped before it read its input")
    return int(stop[1])


# Reports don't stop the program from here on.
gdb.execute("monitor v.set vgdb-error 999999999")
gdb.execute("catch syscall read")
gdb.execute("catch syscall rt_sigprocmask")
while True:
    # Each call stops twice, on its way in and on its way out.
    call = go()
    descriptor, buffer = register("rdi"), register("rsi")
    if go() != call:
        raise gdb.GdbError("a system call didn't return")
    if call == 2:
        # A program of Rattle's starts by asking whether its whole stack is there, with this call: if so, the kernel
        # answers EINVAL. Valgrind only provides the stack as it is used, so the program would find none and stop.
        # Valgrind checks the result just after this stop, so it has to change one instruction later.
        after = register("pc")
        gdb.execute("stepi", to_string=True)
        gdb.execute("set $rax = -22")
        gdb.execute(f"set $pc = {after:#x}")
    elif descriptor == 0:
        break
length = register("rax")
gdb.execute("delete")
# Valgrind marks the buffer as defined when the call is over, which is just after this stop.
gdb.execute("stepi", to_string=True)
gdb.execute("stepi", to_string=True)
gdb.execute(f"monitor make_memory undefined {buffer:#x} {length}")
# A line in Valgrind's own log, since only what follows it can depend on the input.
gdb.execute("monitor v.set log_output")
gdb.execute(f"monitor v.info n_errs_found MARKED {length} BYTES")
gdb.execute("monitor v.set gdb_output")
print(f"marked {length} bytes")
gdb.execute("detach")

# SPDX-FileCopyrightText: 2025 Olivier Dion <odion@efficios.com>
# SPDX-License-Identifier: GPL-2.0-only

import gdb
import os
import shlex
import subprocess

pid_to_testpoints = dict()

# Must match PRODUCER_EXITED_MARKER in stall-buffer/common.py. The marker must
# not appear in a GDB command: `set trace-commands on` echoes commands to the
# output where the marker is looked for.
PRODUCER_EXITED_MARKER = "LTTNG_TEST_PRODUCER_EXITED"


def list_testpoints(path):
    """List all lttng testpoint symbols (both UST and tools) from a binary."""
    cmd = (
        "nm --format=posix %s 2>/dev/null | cut -d ' ' -f 1 | grep -E 'lttng_(ust|tools)_testpoint' | sort | uniq"
        % shlex.quote(path)
    )
    try:
        result = subprocess.check_output(cmd, shell=True)
        if isinstance(result, bytes):
            result = result.decode("utf-8")
        return result.splitlines()
    except subprocess.CalledProcessError:
        return []


def is_lttng_object(filename):
    """Check if an objfile is an LTTng binary or shared library."""
    if not filename:
        return False
    basename = os.path.basename(filename)
    return "lttng" in basename


def get_testpoints(pid):
    if pid not in pid_to_testpoints:
        testpoints = []
        for obj in gdb.objfiles():
            if is_lttng_object(obj.filename):
                testpoints.extend(list_testpoints(obj.filename))
        pid_to_testpoints[pid] = set(testpoints)
    return pid_to_testpoints[pid]


class CallbackBreakpoint(gdb.Breakpoint):
    """
    Breakpoint whose stop() delegates to a Python callback.

    The callback receives the breakpoint and returns whether GDB must stop:
    returning False resumes the inferior without any `continue` command,
    returning True stops it so a batch script proceeds to its next commands.

    Do not set a condition on such a breakpoint: GDB documents that `stop()`
    and breakpoint conditions must not be combined. Filter in the callback.
    """

    def __init__(self, spec, callback):
        super(CallbackBreakpoint, self).__init__(spec)
        self._callback = callback

    def stop(self):
        return self._callback(self)


def parse_and_eval_in_any_frame(expression):
    """
    Evaluate `expression` in the innermost frame where it succeeds and return
    its value, or None if it fails in every frame.

    A TESTPOINT() label can resolve inside an inlined callee (observed on
    s390x: a reclaim task's lock guard constructor) whose frame does not have
    the object a caller wants to read in scope, or has it optimized out.
    Walking out to the frame that owns the expression makes the read reliable
    without hard-coding a function name.
    """
    frame = gdb.newest_frame()
    while frame is not None:
        frame.select()
        try:
            return gdb.parse_and_eval(expression)
        except gdb.error:
            frame = frame.older()

    return None


def install_breakpoint_commands(breakpoints, commands):
    if isinstance(commands, str):
        commands_text = commands
    else:
        commands_text = "\n".join(commands)

    for bp in breakpoints:
        bp.commands = commands_text


def matching_testpoints(prefix):
    """
    Return the testpoint symbols of the selected inferior which start with
    `prefix`: TESTPOINT() symbols are emitted as <name>.<unique-id>.

    Fail the GDB script when no testpoint matches (for example, when the
    symbols of the inferior are stripped).
    """
    pid = gdb.selected_inferior().pid
    testpoints = [
        testpoint for testpoint in get_testpoints(pid) if testpoint.startswith(prefix)
    ]
    if not testpoints:
        raise gdb.GdbError("No testpoint matching '{}' found".format(prefix))

    return testpoints


def break_testpoint(prefix, condition=None):
    """
    Break on the testpoints matching `prefix` (see matching_testpoints()) and
    return the breakpoints.

    `condition` is an optional GDB expression, evaluated in the frame of the
    testpoint, which must hold for a breakpoint to stop.
    """
    breakpoints = []
    for testpoint in matching_testpoints(prefix):
        bp = gdb.Breakpoint(testpoint)
        bp.enabled = True
        if condition is not None:
            bp.condition = condition

        breakpoints.append(bp)

    return breakpoints


def break_exit():
    """
    Break on exit(), announcing the stop with PRODUCER_EXITED_MARKER on GDB's
    output. This tells a producer that ran out of event records apart from one
    that reached its testpoint.
    """

    def announce(bp):
        gdb.write("\n{}\n".format(PRODUCER_EXITED_MARKER))
        gdb.flush()
        return True

    return CallbackBreakpoint("exit", announce)


def break_testpoint_callback(prefix, callback):
    """
    Like break_testpoint(), but the breakpoints delegate their stop decision
    to `callback` (see CallbackBreakpoint).
    """
    breakpoints = []
    for testpoint in matching_testpoints(prefix):
        bp = CallbackBreakpoint(testpoint, callback)
        bp.enabled = True
        breakpoints.append(bp)

    return breakpoints

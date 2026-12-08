#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: 2026 Kienan Stewart <kstewart@efficios.com>
# SPDX-License-Identifier: GPL-2.0-only
#

import logging
import os
import pathlib
import re
import shutil
import signal
import subprocess
import tempfile
import typing


# Helpers available to the GDB scripts which gdb_script() runs.
gdb_helper_script_path = pathlib.Path(__file__).absolute().parents[1] / "gdb_helper.py"


def gdb_exists() -> bool:
    """Return True if GDB can be executed."""
    return shutil.which("gdb") is not None


def gdb_version() -> typing.Optional[typing.Tuple[int, int]]:
    """
    Return the (major, minor) version of the GDB found in PATH, or None
    if it cannot be determined.
    """
    try:
        output = subprocess.check_output(["gdb", "--version"], universal_newlines=True)
    except (OSError, subprocess.CalledProcessError):
        return None

    match = re.search(r"GNU gdb.*?(\d+)\.(\d+)", output)
    if match is None:
        return None

    return (int(match.group(1)), int(match.group(2)))


def gdb_set_logging_command(enabled: bool) -> str:
    """
    Return the GDB command to enable or disable logging.

    The `set logging enabled on|off` form was introduced in GDB 12; older
    versions (e.g. GDB 8.2 on EL8) only accept the deprecated
    `set logging on|off` form.
    """
    value = "on" if enabled else "off"
    version = gdb_version()
    if version is not None and version < (12, 0):
        return "set logging {}".format(value)

    return "set logging enabled {}".format(value)


def gdb_script(
    gdb_commands: typing.List[str],
    subprocess_kwargs: dict = dict(),
    breakpoint_pending: str = "on",
    pagination: str = "off",
    debug: bool = False,
    capture_output: bool = False,
) -> typing.Tuple[subprocess.Popen, tempfile.NamedTemporaryFile]:
    """
    Runs GDB commands as a batch script in a subprocess.

    Returns a tuple (subprocess object, tempfile). This is done
    since the tempfile needs to stay referenced until GDB is
    done, otherwise it may be deleted.

    The script can use the helpers of `gdb_helper.py`.

    With `capture_output`, the output of GDB is piped so that gdb_wait()
    returns it.
    """
    pre = [
        "set breakpoint pending {}".format(breakpoint_pending),
        "set pagination {}".format(pagination),
        "source {}".format(gdb_helper_script_path),
    ]
    if debug:
        # echo each command before it runs.
        echoed = []
        for command in gdb_commands:
            echoed.append("echo + {}\\n".format(command))
            echoed.append(command)

        gdb_commands = echoed

    commands = pre + gdb_commands
    script = tempfile.NamedTemporaryFile(
        prefix="gdb_",
    )
    logging.info("GDB script contents:")
    for command in commands:
        logging.info("  {}".format(command))

    # While NamedTemporaryFile() already returns a value that
    # can be used with write() without opening again, doing a
    # second open allows the context wrapper to perform a flush
    # and fsync before the subprocess is invoked.
    with open(script.name, "w") as f:
        f.write("\n".join(commands))

    gdb_args = ["gdb", "--nx", "--nw", "--batch", "-x", script.name]
    if capture_output:
        subprocess_kwargs = dict(
            subprocess_kwargs, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )

    p = subprocess.Popen(gdb_args, **subprocess_kwargs)
    return (p, script)


def gdb_interrupt_and_wait(process: subprocess.Popen) -> None:
    """
    Interrupt a GDB blocked in `continue` and reap it.

    Only SIGINT/SIGTERM are used so GDB detaches and restores the breakpointed
    instructions; SIGKILL would leave the breakpoints in place and crash the
    daemon with SIGTRAP.
    """
    process.send_signal(signal.SIGINT)
    while process.poll() is None:
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.send_signal(signal.SIGTERM)


def gdb_wait(
    process: subprocess.Popen,
    log: typing.Callable[[str], None],
    timeout_s: typing.Optional[float] = None,
) -> typing.Tuple[typing.List[str], bool]:
    """
    Wait for a GDB started by gdb_script() to exit.

    Returns a tuple (output lines, timed out). The output lines, which are
    only available when GDB was started with `capture_output`, are also
    passed to `log`.

    If `timeout_s` elapses first, GDB is interrupted (see
    gdb_interrupt_and_wait()) and the lines it printed so far are returned.
    """
    timed_out = False
    try:
        output, _ = process.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        gdb_interrupt_and_wait(process)
        output, _ = process.communicate()

    lines = (output or b"").decode("utf-8", errors="ignore").splitlines()
    for line in lines:
        log("GDB: {}".format(line))

    return (lines, timed_out)


def get_logging_format(tap: bool = True) -> str:
    return "{}[%(created)s] - %(levelname)s - %(message)s".format("# " if tap else "")


def get_pipe_max_size() -> int:
    try:
        with open("/proc/sys/fs/pipe-max-size", "r") as f:
            return int(f.read())
    except FileNotFoundError:
        # E.g. FreeBSD
        # Kernel configuration dependant, but defaults to 64 * 1024
        # https://github.com/freebsd/freebsd-src/blob/5b0dc991093c82824f6fe566af947f64f5072264/sys/sys/pipe.h#L33
        return 65536


def shutil_ignore_sockets(
    directory: str, directory_contents: typing.List[str]
) -> typing.List[str]:
    ignore = list()
    for entry in directory_contents:
        full_path = pathlib.Path(os.path.join(directory, entry))
        if full_path.is_socket():
            ignore.append(entry)

    return ignore

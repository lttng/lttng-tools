#!/usr/bin/env python3
#
# SPDX-License-Identifier: GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Kienan Stewart <kstewart@efficios.com>
#

import logging
import os
import pathlib
import platform
import subprocess
import sys
import threading
import time

# Import in-tree test utils
# Modify this depending on where the test file is in the tree
test_utils_import_path = pathlib.Path(__file__).absolute().parents[3] / "utils"
sys.path.insert(0, str(test_utils_import_path))

import lttngtest


def wait_for_file(path, timeout_s=60):
    # type: (pathlib.Path, int) -> None
    deadline = time.monotonic() + timeout_s
    while not path.exists():
        if time.monotonic() >= deadline:
            raise RuntimeError(
                "Timed out after {}s waiting for '{}'".format(timeout_s, path)
            )

        logging.info("Waiting for file '{}'".format(path))
        time.sleep(1)


def test_session_creation_with_relayd_interruption(
    tap,
    test_env,
    channel_count: int = 2,
    channel_success_count: int = 1,
    traced_uid_count: int = 1,
):
    # Note: this test does not exert any post-reconnection functionality
    if not lttngtest.utils.gdb_exists():
        tap.missing_platform_requirement("GDB required to run this test", max_skip=1)
        return

    # Tests that the sessiond doesn't assert when relayd_add_stream fails after N channels worth of streams succeeded.
    assert channel_success_count < channel_count

    traced_users = [None]
    if traced_uid_count > 1:
        traced_users = [
            test_env.create_dummy_user()[1] for _ in range(traced_uid_count)
        ]

    client = lttngtest.LTTngClient(test_env, log=tap.diagnostic)
    output = lttngtest.NetworkSessionOutputLocation(
        "net://{}:{}:{}/".format(
            "localhost",
            test_env.lttng_relayd_control_port,
            test_env.lttng_relayd_data_port,
        )
    )

    session = client.create_session(output=output)
    channels = list()
    for _ in range(channel_count):
        channel = session.add_channel(lttngtest.lttngctl.TracingDomain.User)
        channel.add_recording_rule(
            lttngtest.lttngctl.UserTracepointEventRule("tp:tptest")
        )
        channels.append(channel)

    # Start an app per traced UID, but don't exit
    apps = []
    for user in traced_users:
        app = test_env.launch_wait_trace_test_application(
            100, wait_before_exit=True, run_as=user
        )
        app.trace()
        app.wait_for_tracing_done()
        apps.append(app)

    # Connect gdb to the consumerd and prep for the relayd_add_stream failure
    workdir = lttngtest.TemporaryDirectory("lttngtest_gdb")
    logging.info("Using GDB workdir: '{}'".format(str(workdir.path)))
    consumerd_pid = test_env.lttng_consumerd_get_pid(
        lttngtest.ConsumerType.UST64
        if platform.architecture()[0] == "64bit"
        else lttngtest.ConsumerType.UST32
    )
    gdb_attached_file = workdir.path / "attached"
    gdb_log_file = workdir.path / "log"
    relayd_ready_to_die_file = workdir.path / "limit_break"
    gdb_resume_file = workdir.path / "resume"
    # Per-UID channels have one stream per possible CPU, and the data
    # channels are created before the metadata channel.
    expected_breakpoint_hits = (
        channel_success_count * lttngtest.possible_cpus_array_len()
    )
    script = [
        "set logging file {}".format(str(gdb_log_file)),
        lttngtest.utils.gdb_set_logging_command(True),
        "attach {}".format(consumerd_pid),
        "break relayd_add_stream",
        "shell touch {}".format(str(gdb_attached_file)),
        "continue",
    ]
    if expected_breakpoint_hits > 0:
        script.extend(["continue"] * expected_breakpoint_hits)

    script.extend(
        [
            "shell touch {}".format(relayd_ready_to_die_file),
            # Hold the consumerd at the breakpoint until the test has
            # killed the relayd, otherwise the next streams get added.
            "shell while [ ! -e {} ]; do sleep 0.1; done".format(gdb_resume_file),
            "detach",
        ]
    )
    gdb_process, script_file = lttngtest.utils.gdb_script(script, debug=True)
    wait_for_file(gdb_attached_file)

    start_thread = threading.Thread(target=session.start)
    logging.info("Starting session in another thread")
    start_thread.start()

    wait_for_file(relayd_ready_to_die_file)

    logging.info("Terminating lttng-relayd pid {}".format(test_env._relayd.pid))
    test_env._relayd.terminate()
    logging.info("Waiting for lttng-relayd to exit")
    test_env._relayd.wait()
    logging.info("relayd exit: ret={}".format(test_env._relayd.returncode))

    logging.info("Resuming and detaching GDB")
    gdb_resume_file.touch()
    gdb_process.wait(timeout=60)

    logging.info("Waiting for session start to return")
    start_thread.join()

    # Listing the session queries the memory usage of each channel
    client.list_session_raw(session.name)
    try:
        test_env._sessiond.wait(timeout=1)
        assert False, "sessiond process should not be dead"
    except subprocess.TimeoutExpired:
        pass

    # Confirm that activating and deactivating events works
    for channel in channels:
        channel.disable_recording_rules("tp:tptest")
        channel.add_recording_rule(
            lttngtest.lttngctl.UserTracepointEventRule("tp:tptest")
        )
        channel.add_recording_rule(
            lttngtest.lttngctl.UserTracepointEventRule("tp:tptest2")
        )
        try:
            test_env._sessiond.wait(timeout=1)
            assert False, "sessiond process should not be dead"
        except subprocess.TimeoutExpired:
            pass

    # Confirm that start/stop doesn't crash the sessiond
    session.stop()
    session.start()
    try:
        test_env._sessiond.wait(timeout=1)
        assert False, "sessiond process should not be dead"
    except subprocess.TimeoutExpired:
        pass

    # Quit still open traced applications
    for app in apps:
        app.touch_exit_file()
        app.wait_for_exit()

    # Run another app per traced UID against the broken session to check nothing crashes
    for user in traced_users:
        app2 = test_env.launch_wait_trace_test_application(100, run_as=user)
        app2.trace()
        app2.wait_for_tracing_done()
        app2.wait_for_exit()

    # Attempt a rotation
    try:
        session.rotate()
        assert False, "session rotation worked with dead relayd"
    except lttngtest.lttng.LTTngClientError as e:
        # This is an expected failure
        pass

    session.destroy()

    # Confirm that a new session works fine for basic operations
    session = client.create_session()
    for _ in range(channel_count):
        channel = session.add_channel(lttngtest.lttngctl.TracingDomain.User)
        channel.add_recording_rule(
            lttngtest.lttngctl.UserTracepointEventRule("tp:tptest")
        )

    session.start()
    for user in traced_users:
        app = test_env.launch_wait_trace_test_application(100, run_as=user)
        app.trace()
        app.wait_for_tracing_done()
        app.wait_for_exit()
    session.stop()

    tap.ok(
        "test_session_creation_with_relayd_interruption with channel_count={}, channel_success_count={}, traced_uid_count={}".format(
            channel_count, channel_success_count, traced_uid_count
        )
    )


def test_metadata_push_with_relayd_interruption(tap, test_env):
    """
    Check that the consumer daemon survives losing its relay daemon
    connection in the middle of a metadata push.

    The session daemon pushes metadata to the consumer daemon in two
    steps. First, it sends the command header with the channel key, to
    which the consumer daemon replies once it has found the metadata
    channel. It then sends the metadata string, which the consumer
    daemon appends to the channel it found.

    If the relay daemon connection drops between those two steps, the
    consumer daemon deletes the metadata channel while the push still
    refers to it.

    The test widens the window with two testpoints:

    `consumer_push_metadata_contents` (session daemon):
        The consumer daemon has replied to the command and waits for the
        metadata. Stopping here holds the "push" between its two steps.

    `consumer_channel_deleted` (consumer daemon):
        A channel was just marked as deleted. Reaching it for the
        metadata channel means that the held "push" now refers to a
        deleted channel.

    The relay daemon is killed while the session daemon is held. Another
    application then fills sub-buffers since the consumer daemon only
    notices the loss when it sends data. Once the metadata channel is
    deleted, the session daemon is released and completes the push.
    Recording events in a new session then serves to show that the
    consumer daemon is still functional.
    """
    if not lttngtest.utils.gdb_exists():
        tap.missing_platform_requirement("GDB required to run this test", max_skip=1)
        return

    client = lttngtest.LTTngClient(test_env, log=tap.diagnostic)
    output = lttngtest.NetworkSessionOutputLocation(
        "net://{}:{}:{}/".format(
            "localhost",
            test_env.lttng_relayd_control_port,
            test_env.lttng_relayd_data_port,
        )
    )

    session = client.create_session(output=output)
    channel = session.add_channel(
        lttngtest.lttngctl.TracingDomain.User,
        subbuf_size=os.sysconf("SC_PAGE_SIZE"),
    )
    channel.add_recording_rule(lttngtest.lttngctl.UserTracepointEventRule("*"))
    session.start()

    app = test_env.launch_wait_trace_test_application(1000)

    # Tearing down this application's session pushes the metadata (not
    # sent yet) of the event classes which both applications registered.
    metadata_app = test_env.launch_wait_trace_test_application(1, wait_before_exit=True)
    metadata_app.trace()
    metadata_app.wait_for_tracing_done()

    workdir = lttngtest.TemporaryDirectory("lttngtest_gdb")
    logging.info("Using GDB workdir: '{}'".format(str(workdir.path)))
    consumerd_pid = test_env.lttng_consumerd_get_pid(
        lttngtest.ConsumerType.UST64
        if platform.architecture()[0] == "64bit"
        else lttngtest.ConsumerType.UST32
    )
    consumerd_gdb_attached_file = workdir.path / "consumerd_attached"
    sessiond_gdb_attached_file = workdir.path / "sessiond_attached"
    push_held_file = workdir.path / "push_held"
    push_resume_file = workdir.path / "push_resume"

    # Hold the push between its two steps (look-up and push).
    sessiond_gdb_process, sessiond_gdb_script = lttngtest.utils.gdb_script(
        [
            "attach {}".format(test_env._sessiond.pid),
            "python break_testpoint({!r})".format(
                "lttng_tools_testpoint_consumer_push_metadata_contents"
            ),
            "shell touch {}".format(sessiond_gdb_attached_file),
            "continue",
            "shell touch {}".format(push_held_file),
            "shell while [ ! -e {} ]; do sleep 0.1; done".format(push_resume_file),
            "detach",
            "quit",
        ],
        capture_output=True,
    )
    consumerd_gdb_process = None
    try:
        wait_for_file(sessiond_gdb_attached_file)

        metadata_app.touch_exit_file()
        wait_for_file(push_held_file)

        # Exits once the metadata channel is deleted.
        consumerd_gdb_process, consumerd_gdb_script = lttngtest.utils.gdb_script(
            [
                "attach {}".format(consumerd_pid),
                # Sending to the killed relay daemon raises SIGPIPE.
                "handle SIGPIPE nostop noprint pass",
                "python break_testpoint({!r}, condition={!r})".format(
                    "lttng_tools_testpoint_consumer_channel_deleted",
                    '$_streq(channel->name, "metadata")',
                ),
                "shell touch {}".format(consumerd_gdb_attached_file),
                "continue",
                "detach",
                "quit",
            ],
            capture_output=True,
        )
        wait_for_file(consumerd_gdb_attached_file)

        logging.info("Terminating lttng-relayd pid {}".format(test_env._relayd.pid))
        test_env._relayd.terminate()
        test_env._relayd.wait()
        # Fill some sub-buffers to trigger the consumption and detection
        # of the dead relay daemon connection.
        app.trace()

        logging.info("Waiting for the consumer daemon to delete the metadata channel")
        _, timed_out = lttngtest.utils.gdb_wait(
            consumerd_gdb_process, tap.diagnostic, timeout_s=60
        )
        assert (
            not timed_out and consumerd_gdb_process.returncode == 0
        ), "The consumer daemon did not delete the metadata channel"
    finally:
        logging.info("Resuming the metadata push")
        push_resume_file.touch()
        lttngtest.utils.gdb_wait(sessiond_gdb_process, tap.diagnostic, timeout_s=60)
        if consumerd_gdb_process is not None and consumerd_gdb_process.poll() is None:
            lttngtest.utils.gdb_interrupt_and_wait(consumerd_gdb_process)

    metadata_app.wait_for_exit()
    app.wait_for_exit()

    # Destroying the session currently fails since its relay daemon is
    # gone; it's a known issue at this time.
    try:
        session.destroy()
    except lttngtest.lttng.LTTngClientError:
        pass

    # Attempt tracing to verify the basic health of the daemons.
    trace_path = test_env.create_temporary_directory("trace")
    session = client.create_session(
        output=lttngtest.LocalSessionOutputLocation(trace_path)
    )
    channel = session.add_channel(lttngtest.lttngctl.TracingDomain.User)
    channel.add_recording_rule(lttngtest.lttngctl.UserTracepointEventRule("tp:tptest"))
    session.start()
    app = test_env.launch_wait_trace_test_application(100)
    app.trace()
    app.wait_for_tracing_done()
    app.wait_for_exit()
    session.stop()
    session.destroy()

    received, discarded = lttngtest.count_events(trace_path)
    assert received == 100, "Expected 100 event records, got {}".format(received)

    tap.ok("test_metadata_push_with_relayd_interruption")

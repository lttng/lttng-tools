#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: 2026 Kienan Stewart <kstewart@efficios.com>
# SPDX-License-Identifier: GPL-2.0-only
#

import contextlib
import ctypes
import logging
import os
import pathlib
import sys

# Import in-tree test utils
test_utils_import_path = pathlib.Path(__file__).absolute().parents[2] / "utils"
sys.path.insert(0, str(test_utils_import_path))

import lttngtest
import common

headers_dir = pathlib.Path(__file__).absolute().parents[0] / "lttngctl"
sys.path.insert(0, str(headers_dir))
import lttng
import defaults as lttng_native_defaults


def _agent_domain_type_and_channel_name(domain: lttngtest.lttngctl.TracingDomain):
    return {
        lttngtest.lttngctl.TracingDomain.JUL: (
            lttng.LTTNG_DOMAIN_JUL,
            lttng_native_defaults.DEFAULT_JUL_CHANNEL_NAME,
        ),
        lttngtest.lttngctl.TracingDomain.Log4j: (
            lttng.LTTNG_DOMAIN_LOG4J,
            lttng_native_defaults.DEFAULT_LOG4J_CHANNEL_NAME,
        ),
        lttngtest.lttngctl.TracingDomain.Log4j2: (
            lttng.LTTNG_DOMAIN_LOG4J2,
            lttng_native_defaults.DEFAULT_LOG4J2_CHANNEL_NAME,
        ),
        lttngtest.lttngctl.TracingDomain.Python: (
            lttng.LTTNG_DOMAIN_PYTHON,
            lttng_native_defaults.DEFAULT_PYTHON_CHANNEL_NAME,
        ),
    }[domain]


@contextlib.contextmanager
def _agent_handle(session, agent_domain_type):
    domain_instance = lttng.struct_lttng_domain()
    domain_instance.type = agent_domain_type
    domain_instance.buf_type = lttng.LTTNG_BUFFER_PER_UID
    handle = lttng.lttng_create_handle(
        session.name.encode(), ctypes.pointer(domain_instance)
    )
    assert handle, "Failed to create handle"
    try:
        yield handle
    finally:
        lttng.lttng_destroy_handle(handle)


def _enable_channel(handle, channel_name):
    channel_instance = lttng.struct_lttng_channel()
    lttng.lttng_channel_set_default_attr(
        ctypes.byref(handle.contents.domain), channel_instance.attr
    )
    channel_instance.name = channel_name.encode()
    return lttng.lttng_enable_channel(handle, ctypes.pointer(channel_instance))


def _channel_enabled_states(session, domain):
    return {channel.name: channel.is_enabled for channel in session.channels(domain)}


def test_enable_agent_channel_invalid_name(
    tap, test_env, domain: lttngtest.lttngctl.TracingDomain
):
    """
    Check that a rejected agent channel creation doesn't alter the user space
    domain.
    """
    agent_domain_type, _ = _agent_domain_type_and_channel_name(domain)
    user_domain = lttngtest.lttngctl.TracingDomain.User
    client = lttngtest.LTTngClient(test_env, log=tap.diagnostic)
    session = client.create_session()
    session.add_channel(user_domain, "disabled-chan").disable()

    with _agent_handle(session, agent_domain_type) as agent_handle:
        # An empty name means the default channel name of the user space domain.
        for channel_name in ["meow", "", "disabled-chan"]:
            err = _enable_channel(agent_handle, channel_name)
            assert (
                err == -lttng.LTTNG_ERR_INVALID_CHANNEL_NAME
            ), "Agent channel named `{}` not rejected: err={}".format(channel_name, err)

    channel_enabled_states = _channel_enabled_states(session, user_domain)
    assert channel_enabled_states == {
        "disabled-chan": False
    }, "Unexpected user space channels after rejections: {}".format(
        channel_enabled_states
    )

    tap.ok("test_enable_agent_channel_invalid_name domain={} passed".format(domain))


def test_disable_agent_channel(tap, test_env, domain: lttngtest.lttngctl.TracingDomain):
    """
    Check that an agent domain handle can only disable the default channel of
    its domain.
    """
    agent_domain_type, agent_channel_name = _agent_domain_type_and_channel_name(domain)
    user_domain = lttngtest.lttngctl.TracingDomain.User
    client = lttngtest.LTTngClient(test_env, log=tap.diagnostic)
    session = client.create_session()
    session.add_channel(user_domain, "ust-chan")

    with _agent_handle(session, agent_domain_type) as agent_handle:
        err = _enable_channel(agent_handle, agent_channel_name)
        assert err >= 0, "Failed to create agent channel: {}".format(
            common.error_message(err)
        )

        for channel_name in ["meow", "ust-chan"]:
            err = lttng.lttng_disable_channel(agent_handle, channel_name.encode())
            assert (
                err == -lttng.LTTNG_ERR_INVALID_CHANNEL_NAME
            ), "Disabling `{}` with an agent handle not rejected: err={}".format(
                channel_name, err
            )

        # Disabling an already disabled channel should succeed.
        for _ in range(2):
            err = lttng.lttng_disable_channel(agent_handle, agent_channel_name.encode())
            assert err >= 0, "Failed to disable agent channel: {}".format(
                common.error_message(err)
            )

    channel_enabled_states = _channel_enabled_states(session, user_domain)
    expected_channel_enabled_states = {"ust-chan": True, agent_channel_name: False}
    assert (
        channel_enabled_states == expected_channel_enabled_states
    ), "Unexpected channel states: {}".format(channel_enabled_states)

    tap.ok("test_disable_agent_channel domain={} passed".format(domain))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format=lttngtest.utils.get_logging_format())
    tests = list()
    for domain in [
        lttngtest.lttngctl.TracingDomain.User,
        lttngtest.lttngctl.TracingDomain.JUL,
        lttngtest.lttngctl.TracingDomain.Python,
        lttngtest.lttngctl.TracingDomain.Log4j,
        lttngtest.lttngctl.TracingDomain.Log4j2,
    ]:
        tests.extend(
            [
                {
                    "fn": common.test_enable_channel_create,
                    "kwargs": {
                        "enabled": True,
                        "domain": domain,
                    },
                },
                {
                    "fn": common.test_enable_channel_create,
                    "kwargs": {
                        "enabled": False,
                        "domain": domain,
                    },
                },
            ]
        )

    for domain in [
        lttngtest.lttngctl.TracingDomain.JUL,
        lttngtest.lttngctl.TracingDomain.Python,
        lttngtest.lttngctl.TracingDomain.Log4j,
        lttngtest.lttngctl.TracingDomain.Log4j2,
    ]:
        tests.extend(
            [
                {
                    "fn": test_enable_agent_channel_invalid_name,
                    "kwargs": {"domain": domain},
                },
                {
                    "fn": test_disable_agent_channel,
                    "kwargs": {"domain": domain},
                },
            ]
        )

    tap = lttngtest.TapGenerator(len(tests))
    for test in tests:
        if "skip" in test and test["skip"]:
            tap.skip(
                "Skipping test '{}' with args: {}".format(
                    test["fn"].__name__, test["kwargs"]
                )
            )
            continue

        env_kwargs = test["env_kwargs"] if "env_kwargs" in test else dict()
        with lttngtest.test_environment(
            with_sessiond=True, log=tap.diagnostic, **env_kwargs
        ) as test_env:
            # Set LTTNG_RUNDIR for the tests
            try:
                rundir = (
                    test_env.lttng_rundir
                    if test_env.lttng_rundir
                    else test_env.lttng_home_location / ".lttng"
                )
                tap.diagnostic("Setting LTTNG_RUNDIR: {}".format(rundir))
                os.environ["LTTNG_RUNDIR"] = str(rundir)
                tap.diagnostic(
                    "Starting test '{}' with args: {}".format(
                        test["fn"].__name__, test["kwargs"]
                    )
                )
                test["fn"](tap, test_env, **test["kwargs"])
            except Exception as e:
                logging.exception("Unhandled exception")
                tap.fail("Unhandled exception: {}".format(e))
            finally:
                del os.environ["LTTNG_RUNDIR"]

    sys.exit(0 if tap.is_successful else 1)

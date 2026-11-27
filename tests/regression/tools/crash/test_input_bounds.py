#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: Kienan Stewart <kstewart@efficios.com>
# SPDX-License-Identifier: GPL-2.0-only
#
"""
Validate that lttng-crash doesn't read out of bounds while
parsing files that look like ringbuffers.
"""

import copy
import enum
import json
import logging
import os
import pathlib
import sys
import subprocess
from typing import Any, Callable, Dict, List, Optional

# Import in-tree test utils
# Modify this depending on where the test file is in the tree
test_utils_import_path = pathlib.Path(__file__).absolute().parents[3] / "utils"
sys.path.insert(0, str(test_utils_import_path))

import lttngtest
import bt2


normand_import_path = (
    pathlib.Path(__file__).absolute().parents[3] / "vendor" / "normand"
)
sys.path.insert(0, str(normand_import_path))

import normand

# Layout of the default buffer file (see ringbuffer_data.normand):
#
#   0                     Header, counters, and the commit_hot, buf_wsb,
#                         and sb arrays
#   BACKEND_PAGES_OFFSET  Backend pages structures, one per data area
#   data_area_offset(i)   Data area `i`, from 0 to `NUM_SUBBUF`, the last
#                         one being of the extra sub-buffer which the
#                         reader owns
#   FILE_SIZE             End of file
WORD_SIZE = 8
SUBBUF_SIZE = 4096
NUM_SUBBUF = 4
DATA_AREA_COUNT = NUM_SUBBUF + 1
# The size is arbitrary, it can be anything >= 8.
ARRAY_ELEMENT_SIZE = 16
BACKEND_PAGES_OFFSET = 512
SUBBUF_DATA_OFFSET = 1024
# Attributes which are a word of the traced application.
WORD_SIZED_ATTRIBUTES = [
    "prod_offset",
    "consumed_offset",
    "commit_hot_seq",
    "buf_wsb_id",
    "sb_array_shmp_offset",
    "sb_backend_p_offset",
]

PACKET_HEADER_SIZE = 20
# Trace which lttng-crash extracts in the output directory itself.
OUTPUT_DIR_TRACE = "."

# lttng-crash is killed when it runs for longer than this.
COMMAND_TIMEOUT_SECONDS = 30


def data_area_offset(index: int) -> int:
    return SUBBUF_DATA_OFFSET + SUBBUF_SIZE * index


FILE_SIZE = data_area_offset(DATA_AREA_COUNT)
READER_DATA_AREA_INDEX = DATA_AREA_COUNT - 1
U64_MAX = 2**64 - 1


class ByteOrder(enum.Enum):
    LITTLE = "little"
    BIG = "big"


def get_metadata_str(byte_order: ByteOrder = ByteOrder.LITTLE) -> str:
    def uint_field_class(length: int, *roles: str) -> Dict[str, Any]:
        field_class: Dict[str, Any] = {
            "type": "fixed-length-unsigned-integer",
            "length": length,
            "byte-order": "{}-endian".format(byte_order.value),
            "alignment": 8,
        }

        if roles:
            field_class["roles"] = list(roles)

        return field_class

    def struct_field_class(*members: Any) -> Dict[str, Any]:
        return {
            "type": "structure",
            "member-classes": [
                {"name": name, "field-class": field_class}
                for name, field_class in members
            ],
        }

    fragments = [
        {"type": "preamble", "version": 2},
        {
            "type": "trace-class",
            "packet-header-field-class": struct_field_class(
                ("magic", uint_field_class(32, "packet-magic-number"))
            ),
        },
        {
            "type": "data-stream-class",
            "packet-context-field-class": struct_field_class(
                ("content_size", uint_field_class(64, "packet-content-length")),
                ("packet_size", uint_field_class(64, "packet-total-length")),
            ),
            "event-record-header-field-class": struct_field_class(
                ("id", uint_field_class(8, "event-record-class-id"))
            ),
        },
        {
            "type": "event-record-class",
            "name": "ev",
            "payload-field-class": struct_field_class(("value", uint_field_class(8))),
        },
    ]

    return "".join("\x1e" + json.dumps(fragment) for fragment in fragments)


def make_packet(
    event_value: int,
    is_closed: bool = True,
    packet_size: int = SUBBUF_SIZE,
    event_count: int = 10,
) -> Dict[str, int]:
    """
    Returns the description of a packet, which the `packet` macro of
    ringbuffer_data.normand generates, with `event_count` events which
    carry `event_value`.

    The commit count of an open packet is its content size in bytes,
    that is `PACKET_HEADER_SIZE + 2 * event_count`.
    """
    return {
        "event_value": event_value,
        "event_count": event_count,
        "is_closed": int(is_closed),
        "packet_size": packet_size,
    }


def extractable_buffer_changes(
    packets: Optional[Dict[int, Dict[str, int]]] = None,
    commit_counts: Optional[List[int]] = None,
    sub_buffer_ids: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """
    Returns the changes to the default buffer file which make it a ring
    buffer of which lttng-crash extracts the sub-buffer between the
    consumed counter (0) and the produced counter (`SUBBUF_SIZE`).

    `packets` maps a backend sub-buffer index to the packet of its data
    area (by default, a full packet of ten events in backend
    sub-buffer 0). `commit_counts` and `sub_buffer_ids` are, for each
    writer sub-buffer, its commit count and the ID of the backend
    sub-buffer it owns.

    The events of backend sub-buffer N all carry the value N.
    """
    if packets is None:
        packets = {0: make_packet(0)}

    return {
        # Auto-calculate in normand
        "prod_offset": None,
        "consumed_offset": None,
        "consumed": 0,
        "produced": SUBBUF_SIZE,
        # Offsets from the start of a packet, see make_packet().
        "content_size": 4,
        "packet_size": 12,
        "commit_counts": commit_counts or [SUBBUF_SIZE, 0, 0, 0],
        "sub_buffer_ids": sub_buffer_ids or [0, 1, 2, 3],
        # Backend sub-buffer N has backend pages structure N, which gives
        # the offset of data area N.
        "backend_pages_offsets": [
            BACKEND_PAGES_OFFSET + ARRAY_ELEMENT_SIZE * i
            for i in range(DATA_AREA_COUNT)
        ],
        "sub_buffer_data_offsets": [
            data_area_offset(i) for i in range(DATA_AREA_COUNT)
        ],
        "packets": packets,
    }


def read_event_values(trace_dir: pathlib.Path) -> List[int]:
    # An explicit `ctf.fs` component only reads the trace of `trace_dir`,
    # whereas a path makes bt2 discover the traces of its subdirectories too.
    spec = bt2.ComponentSpec.from_named_plugin_and_component_class(
        "ctf", "fs", {"inputs": [str(trace_dir)]}
    )

    return [
        int(msg.event.payload_field["value"])
        for msg in bt2.TraceCollectionMessageIterator(spec)
        if type(msg) is bt2._EventMessageConst
    ]


def get_abi_str(major: int, minor: int) -> str:
    test_dir = pathlib.Path(__file__).parents[0]
    abi_str = ""
    with open(str(test_dir / "abi_unknown.normand"), "r") as f:
        abi_str = f.read() + "\n"

    if major in [0, 1] and minor == 0:
        with open(str(test_dir / "abi_0_0.normand"), "r") as f:
            abi_str += f.read()

    with open(str(test_dir / "ringbuffer_data.normand"), "r") as f:
        abi_str += f.read()

    return abi_str


class Vars(dict):
    def __init__(self, changes: Optional[Dict[str, Any]] = None):
        self.update(
            {
                "magic": [
                    0x17,
                    0x7B,
                    0xF1,
                    0x77,
                    0xBF,
                    0x17,
                    0x7B,
                    0xF1,
                    0x77,
                    0xBF,
                    0x17,
                    0x7B,
                    0xF1,
                    0x77,
                    0xBF,
                    0x17,
                ],
                # When this is None, normand will use the offset of the _end label
                "mmap_length": None,
                "endian": 0x1234,
                # Default ABI: 1_0
                "major": 1,
                "minor": 0,
                "word_size": WORD_SIZE,  # or 4
                "layout_type": 0,
                #
                # ABI 0_0 and 1_0
                #
                # Offset
                "prod_offset": 0,
                "consumed_offset": 0,
                "commit_hot_array": None,  # let normand decide an offset by default
                "commit_hot_seq": 0,
                "buf_wsb_array": None,
                "buf_wsb_id": 0,
                "sb_array": None,
                "sb_array_shmp_offset": 0,
                "sb_backend_p_offset": 0,
                "content_size": 0,
                "packet_size": 0,
                # Length: a word of the traced application for the first six.
                "length_prod_offset": WORD_SIZE,
                "length_consumed_offset": WORD_SIZE,
                "length_commit_hot_seq": WORD_SIZE,
                "length_buf_wsb_id": WORD_SIZE,
                "length_sb_array_shmp_offset": WORD_SIZE,
                "length_sb_backend_p_offset": WORD_SIZE,
                "length_content_size": 8,
                "length_packet_size": 8,
                # Strides must be non-zero. They default to the value of
                # `array_element_size`.
                "stride_commit_hot_array": None,
                "stride_buf_wsb_array": None,
                "stride_sb_array": None,
                # Misc
                # Provide a valid geometry by default
                # buf_size == subbuf_size * num_subbuf
                # subbuf_size & num_subbuf must be powers of 2
                # subbuf_size must be at least 4096
                "buf_size": SUBBUF_SIZE * NUM_SUBBUF,
                "subbuf_size": SUBBUF_SIZE,
                "num_subbuf": NUM_SUBBUF,
                "mode": 0,
                #
                # Internal variables for testing only, not part of the ABI
                #
                "consumed": 0,
                "produced": 0,
                "array_element_size": ARRAY_ELEMENT_SIZE,
                "commit_counts": [],
                "sub_buffer_ids": [],
                "backend_pages_offsets": [],
                # Values of the `p` member of each backend pages structure.
                "sub_buffer_data_offsets": [],
                # Offset of a value from the start of its array element.
                "array_value_offset": 0,
                # Packet of a data area, by backend sub-buffer index (see
                # make_packet()).
                "packets": {},
                # `(offset, value)` 64-bit words of a data area, by backend
                # sub-buffer index.
                "sub_buffer_words": {},
            }
        )
        if changes is not None:
            self.update(changes)


def generate_buffer_file(
    changes: Optional[Dict[str, Any]] = None,
    byte_order: ByteOrder = ByteOrder.LITTLE,
) -> bytes:
    abi_vars = Vars(changes)
    abi_str = ("!le\n" if byte_order is ByteOrder.LITTLE else "!be\n") + get_abi_str(
        abi_vars["major"], abi_vars["minor"]
    )

    logging.debug(abi_str)
    logging.debug(abi_vars)
    try:
        data = normand.parse(abi_str, init_variables=abi_vars)
    except normand.ParseError as e:
        for msg in e.messages:
            logging.error("{} at {}".format(msg.text, msg.text_location))
        raise

    logging.debug("Data:\n{}".format(data.data))
    logging.info("Data length: {}".format(len(data.data)))
    return bytes(data.data)


def write_trace_dir(trace_dir: pathlib.Path, buffer_file: bytes) -> None:
    """
    Creates `trace_dir` with a metadata file and `buffer_file` as `data`.
    """
    trace_dir.mkdir(parents=True)
    with open(str(trace_dir / "metadata"), "w") as f:
        f.write(get_metadata_str())

    with open(str(trace_dir / "data"), "wb") as f:
        f.write(buffer_file)


class Case:
    def __init__(
        self,
        description: str,
        changes: Optional[Dict[str, Any]] = None,
        truncate_to: Optional[int] = None,
        expected_returncode: int = 0,
        expected_output_files: List[str] = ["metadata"],
        expected_event_values: Optional[Dict[str, List[int]]] = None,
        byte_order: ByteOrder = ByteOrder.LITTLE,
        extra_buffer_files: Optional[Dict[str, bytes]] = None,
        prepare_input: Optional[Callable[[pathlib.Path], None]] = None,
        check_output: Optional[Callable[[pathlib.Path], None]] = None,
    ):
        self.description = description
        self.changes = changes
        self.truncate_to = truncate_to
        self.expected_returncode = expected_returncode
        self.expected_output_files = expected_output_files
        # Values of the events of each extracted trace, in order, by trace
        # directory relative to the output directory.
        self.expected_event_values = expected_event_values or {}
        # Byte order of the buffer file and of its trace.
        self.byte_order = byte_order
        # Contents of the files to write next to `data`, by name.
        self.extra_buffer_files = extra_buffer_files or {}
        # Called with the input directory once its buffer files are written.
        self.prepare_input = prepare_input
        # Called with the output directory instead of comparing its entries
        # with `expected_output_files`.
        self.check_output = check_output

    def setup(self, input_dir: pathlib.Path, output_dir: pathlib.Path):
        input_dir.mkdir()
        assert not output_dir.is_dir(), "output directory '{}' should not exist".format(
            output_dir
        )

        # A metadata file must be present in the input_dir.
        # The metadata file is copied as is.
        metadata_file = input_dir / "metadata"
        data_file = input_dir / "data"
        with open(str(metadata_file), "w") as f:
            # In lttng-tools <= 2.16, the file must be at least 32 bytes
            # or lttng-crash will always exit with non-zero exit code
            f.write(get_metadata_str(self.byte_order))

        data = generate_buffer_file(self.changes, self.byte_order)

        with open(str(data_file), "wb") as f:
            f.write(data)
            if self.truncate_to is not None:
                logging.info(
                    "{} data file to {} bytes".format(
                        ("Truncating" if self.truncate_to < len(data) else "Padding"),
                        self.truncate_to,
                    )
                )
                f.truncate(self.truncate_to)

        for name, contents in self.extra_buffer_files.items():
            with open(str(input_dir / name), "wb") as f:
                f.write(contents)

        if self.prepare_input is not None:
            self.prepare_input(input_dir)


def test(
    tap: lttngtest.TapGenerator,
    test_env: lttngtest._Environment,
    test_case: Case,
) -> None:
    test_temp_dir = lttngtest.environment.TemporaryDirectory("test")
    input_dir = test_temp_dir.path / "input"
    output_dir = test_temp_dir.path / "output"
    test_case.setup(input_dir, output_dir)

    args = [
        str(test_env.default_profile().lttng_crash_path),
        "-v",
        "-x",
        str(output_dir),
        str(input_dir),
    ]
    logging.info("Running command: {}".format(" ".join(args)))
    p = subprocess.Popen(args)
    try:
        p.wait(timeout=COMMAND_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        logging.error("Command timed out, killing it")
        p.kill()
        p.wait()

    logging.info("Process return code: {}".format(p.returncode))

    if test_case.check_output is not None:
        test_case.check_output(output_dir)
    else:
        # Validate the output directory contains the expected files and
        # directories, at any depth, and no others
        children = list()
        for child in output_dir.rglob("*"):
            children.append(str(child.relative_to(output_dir)))

        missing_files = set(test_case.expected_output_files) - set(children)
        assert (
            len(missing_files) == 0
        ), "The following expected output files are missing: {}".format(missing_files)

        extra_files = set(children) - set(test_case.expected_output_files)
        assert (
            len(extra_files) == 0
        ), "The following output files are unexpected: {}".format(extra_files)

    # When a subprocess exists due a to a signal, Python sets the returncode
    # to the signal number and sets the highest bit (to make it negative), e.g.
    #  -6: ABRT
    #  -8: SIGFPE
    # -11: SIGSEGV
    assert (
        p.returncode == test_case.expected_returncode
    ), "Returncode {} doesn't match expectation: {}".format(
        p.returncode, test_case.expected_returncode
    )

    # bt2 raises when it can't decode a trace, which fails the case.
    for trace_dir, expected_values in test_case.expected_event_values.items():
        values = read_event_values(output_dir / trace_dir)
        assert (
            values == expected_values
        ), "Event values {} of trace '{}' don't match expectation: {}".format(
            values, trace_dir, expected_values
        )


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format=lttngtest.utils.get_logging_format())
    tests = [
        Case("Default test buffer is valid"),
        Case("Small files cause an error", truncate_to=31, expected_returncode=1),
        Case("Modules layout_type is skipped", changes={"layout_type": 1}),
        Case(
            "Unknown ABI major version causes an error",
            changes={"major": -1},
            expected_returncode=1,
        ),
        Case("Unknown layout_type is skipped", changes={"layout_type": -1}),
        Case("Invalid magic is skipped", changes={"magic": [x for x in range(16)]}),
        Case("Unknown endianness is skipped", changes={"endian": -1}),
        Case(
            "Zero-length mmap causes an error",
            changes={"mmap_length": 0},
            expected_returncode=1,
        ),
        Case(
            "Mmap larger than file causes an error",
            truncate_to=2048,
            changes={"mmap_length": 65536},
            expected_returncode=1,
        ),
        Case("Mmap smaller than file is OK", truncate_to=65536),
    ]

    # The events of the trace directories which these add are those of
    # backend sub-buffer 1.
    def other_buffer_file() -> bytes:
        return generate_buffer_file(
            extractable_buffer_changes(
                packets={1: make_packet(1)},
                sub_buffer_ids=[1, 0, 2, 3],
            )
        )

    # What a symbolic link of the input tree points to is outside of that
    # tree, next to the input directory.
    def replace_files_with_links(input_dir: pathlib.Path) -> None:
        outside_dir = input_dir.parent / "outside"
        outside_dir.mkdir()
        for name in ("metadata", "data"):
            (input_dir / name).rename(outside_dir / name)
            (input_dir / name).symlink_to(outside_dir / name)

    def add_link_to_trace_dir(input_dir: pathlib.Path) -> None:
        write_trace_dir(input_dir.parent / "outside" / "trace", other_buffer_file())
        (input_dir / "sub").symlink_to("../outside/trace")

    def add_nested_trace_dir(input_dir: pathlib.Path) -> None:
        write_trace_dir(input_dir / "sub", other_buffer_file())

    def add_links_to_ancestors(input_dir: pathlib.Path) -> None:
        add_nested_trace_dir(input_dir)
        (input_dir / "loop").symlink_to(".")
        (input_dir / "sub" / "back").symlink_to("..")

    def add_fifo(input_dir: pathlib.Path) -> None:
        os.mkfifo(str(input_dir / "fifo"))

    # Directories of the chain which `add_directory_chain()` creates.
    chain_directory_count = 20

    # Each directory of the chain has two symbolic links to the next one,
    # and the last one contains a trace.
    def add_directory_chain(input_dir: pathlib.Path) -> None:
        chain = [
            input_dir.parent / "chain-{}".format(index)
            for index in range(chain_directory_count)
        ]

        for directory in chain[:-1]:
            directory.mkdir()

        write_trace_dir(chain[-1], other_buffer_file())

        for directory, next_directory in zip(chain, chain[1:]):
            for name in ("a", "b"):
                (directory / name).symlink_to(next_directory)

        (input_dir / "chain").symlink_to(chain[0])

    # Whichever of `a` and `b` lttng-crash visits first, it skips the other.
    def check_directory_chain_output(output_dir: pathlib.Path) -> None:
        top_level_entries = sorted(child.name for child in output_dir.iterdir())
        assert top_level_entries == [
            "chain",
            "data",
            "metadata",
        ], "Unexpected output files: {}".format(top_level_entries)

        chain_dirs = [
            path for path in (output_dir / "chain").rglob("*") if path.is_dir()
        ]
        assert (
            len(chain_dirs) == chain_directory_count - 1
        ), "Expected {} output directories under `chain`, got {}".format(
            chain_directory_count - 1, len(chain_dirs)
        )

        trace_dirs = [path.parent for path in (output_dir / "chain").rglob("metadata")]
        assert (
            len(trace_dirs) == 1
        ), "Expected one extracted chain trace, got {}".format(len(trace_dirs))

        values = read_event_values(trace_dirs[0])
        assert (
            values == [1] * 10
        ), "Unexpected event values of the chain trace: {}".format(values)

    nested_output_files = ["metadata", "data", "sub", "sub/metadata", "sub/data"]
    nested_event_values = {OUTPUT_DIR_TRACE: [0] * 10, "sub": [1] * 10}

    tests.extend(
        [
            Case(
                "Trace directory made of symbolic links is extracted",
                changes=extractable_buffer_changes(),
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
                prepare_input=replace_files_with_links,
            ),
            Case(
                "Symbolic link to a trace directory is followed",
                changes=extractable_buffer_changes(),
                expected_output_files=nested_output_files,
                expected_event_values=nested_event_values,
                prepare_input=add_link_to_trace_dir,
            ),
            Case(
                "Trace directory nested in a trace directory is extracted",
                changes=extractable_buffer_changes(),
                expected_output_files=nested_output_files,
                expected_event_values=nested_event_values,
                prepare_input=add_nested_trace_dir,
            ),
            Case(
                "Symbolic links to ancestor directories are skipped",
                changes=extractable_buffer_changes(),
                expected_output_files=nested_output_files,
                expected_event_values=nested_event_values,
                prepare_input=add_links_to_ancestors,
            ),
            Case(
                "FIFO of a trace directory is not opened",
                changes=extractable_buffer_changes(),
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
                prepare_input=add_fifo,
            ),
            Case(
                "Directory reachable through several paths is extracted once",
                changes=extractable_buffer_changes(),
                expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
                prepare_input=add_directory_chain,
                check_output=check_directory_chain_output,
            ),
        ]
    )

    produced_more_than_consumed = {
        # The producer is in the third sub-buffer, the consumer in the first
        "produced": 2 * SUBBUF_SIZE + 43,
        "consumed": 140,
        # Auto-calculate in normand
        "prod_offset": None,
        "consumed_offset": None,
        "commit_counts": [8],
    }
    per_abi_tests = [
        Case(
            "Unsupported layout minor version",
            changes={
                "minor": -1,
            },
            expected_returncode=1,
        ),
        # Use zeros to catch divide-by zero
        Case(
            "Zero subbuf size",
            changes={**produced_more_than_consumed, **{"subbuf_size": 0}},
            expected_returncode=1,
        ),
        Case(
            "Zero num_subbuf",
            changes={**produced_more_than_consumed, **{"num_subbuf": 0}},
            expected_returncode=1,
        ),
    ]

    for attr in [
        "prod_offset",
        "consumed_offset",
    ]:
        per_abi_tests.extend(
            [
                Case(
                    "Read attribute size '{}' zero-length".format(attr),
                    changes={"length_{}".format(attr): 0},
                    expected_returncode=1,
                ),
                Case(
                    "Read attribute '{}' out of bounds".format(attr),
                    changes={attr: 101010102},
                    expected_returncode=1,
                ),
            ]
        )

    for attr in [
        "commit_hot_array",
        "buf_wsb_array",
        "sb_array",
    ]:
        per_abi_tests.append(
            Case(
                "Array attribute '{}' out of bounds".format(attr),
                changes={**produced_more_than_consumed, **{attr: 101010101}},
                expected_returncode=1,
            )
        )

    # These aren't covered in the above array iteration since they require individual changes.
    per_abi_tests.append(
        Case(
            "Array attribute 'commit_hot_array' stride out of bounds",
            changes={
                **produced_more_than_consumed,
                **{
                    # For the writer_subbuf_index to be >= 1 so the stride calculation isn't multiplied by 0
                    "consumed": SUBBUF_SIZE + 24,
                    "stride_commit_hot_array": 1010101010,
                },
            },
            expected_returncode=1,
        )
    )

    per_abi_tests.append(
        Case(
            "Array attribute 'buf_wsb_array' stride out of bounds",
            changes={
                **produced_more_than_consumed,
                **{
                    # For the writer_subbuf_index to be >= 1 so the stride calculation isn't multiplied by 0
                    "consumed": SUBBUF_SIZE + 24,
                    # The commit seq must be > 0.
                    "commit_counts": [0, 1],
                    "stride_buf_wsb_array": 1010101010,
                },
            },
            expected_returncode=1,
        )
    )

    per_abi_tests.append(
        Case(
            "Array attribute 'sb_array' stride out of bounds",
            changes={
                **produced_more_than_consumed,
                **{
                    "consumed": SUBBUF_SIZE + 24,
                    # The commit seq must be > 0.
                    "commit_counts": [0, 1],
                    # Set the data so that the backend_subbuf_index is 1
                    "sub_buffer_ids": [0, 1],
                    "stride_sb_array": 1010101010,
                },
            },
            expected_returncode=1,
        )
    )

    # Control the contents of the the buf_wsb_array
    produced_more_than_consumed_with_array_data = {
        **produced_more_than_consumed,
        **{
            # The commit_seq must be > 0, otherwise the the sub-buffer is considered empty
            "commit_counts": [SUBBUF_SIZE],
        },
    }
    out_of_bounds_field_offset = 101010102
    # A field of an array element must be within the stride of its array.
    stride_which_contains_field = out_of_bounds_field_offset + 8
    for attr, attr_changes in {
        "commit_hot_seq": {"stride_commit_hot_array": stride_which_contains_field},
        "buf_wsb_id": {"stride_buf_wsb_array": stride_which_contains_field},
        "sb_array_shmp_offset": {"stride_sb_array": stride_which_contains_field},
        "sb_backend_p_offset": {},
    }.items():
        per_abi_tests.extend(
            [
                Case(
                    "Read attribute size '{}' zero-length".format(attr),
                    changes={
                        **produced_more_than_consumed_with_array_data,
                        **{"length_{}".format(attr): 0},
                    },
                    expected_returncode=1,
                ),
                Case(
                    "Read attribute '{}' out of bounds".format(attr),
                    changes={
                        **produced_more_than_consumed_with_array_data,
                        **attr_changes,
                        **{attr: out_of_bounds_field_offset},
                    },
                    expected_returncode=1,
                ),
            ]
        )

    # These attributes are considered late in processing a lot has to go OK to get there,
    # so more specific setups are required.
    #
    # There are two main axes: when the content requires patching (seq_cc != subbuf_size),
    # and when the subbuffer is already fully committed.
    no_patch_configuration = {
        **produced_more_than_consumed_with_array_data,
        **{
            # Don't run over multiple sub-buffers, just check subbuffer 0
            "produced": SUBBUF_SIZE - 1,
            # This is set to the subbuf size so that the packet_size field is read
            "commit_counts": [SUBBUF_SIZE],
            # This data is used to find the index of the sb_array from the start of the file
            "sub_buffer_ids": [0],
            # At _backend_pages
            "backend_pages_offsets": [BACKEND_PAGES_OFFSET],
            "sub_buffer_data_offsets": [SUBBUF_DATA_OFFSET],
            # Packet size field (offset 0 of data area 0) of 1024 bits,
            # that is 128 bytes.
            "sub_buffer_words": {0: [(0, 1024)]},
        },
    }

    patch_configuration = {
        **no_patch_configuration,
        **{
            "commit_counts": [15],
        },
    }

    for attr in [
        "content_size",
        "packet_size",
    ]:
        per_abi_tests.extend(
            [
                # zero-length attributes for content_size and packet_size are checked here in case lttng-crash
                # doesn't handle them properly as unset
                Case(
                    "Read attribute '{}' size zero-length".format(attr),
                    changes={
                        **(
                            patch_configuration
                            if attr == "content_size"
                            else no_patch_configuration
                        ),
                        **{
                            "length_{}".format(attr): 0,
                        },
                    },
                    expected_returncode=0,
                    expected_output_files=["metadata", "data"],
                ),
                Case(
                    "Read attribute '{}' out of bounds".format(attr),
                    changes={
                        **(
                            patch_configuration
                            if attr == "content_size"
                            else no_patch_configuration
                        ),
                        **{attr: 101010101},
                    },
                    expected_returncode=1,
                ),
            ]
        )

    per_abi_tests.append(
        Case(
            # This is useful to check since a large packet size could be an out of bounds read
            # on a memory mapped file.
            "Ring-buffer packet size is larger than sub-buffer size fails",
            changes={
                **no_patch_configuration,
                **{
                    "packet_size": 8,
                    "sub_buffer_words": {
                        # Packet size field (now at offset 8) of twice the
                        # sub-buffer size.
                        0: [(0, 1024), (8, 8 * 2 * SUBBUF_SIZE)]
                    },
                },
            },
            expected_returncode=1,
        )
    )

    # The events of the extracted trace show that the right data is copied.
    open_packet = make_packet(0, is_closed=False)
    open_packet_commit_count = PACKET_HEADER_SIZE + 2 * 10
    partial_sub_buffer_changes = extractable_buffer_changes(
        packets={0: open_packet},
        commit_counts=[open_packet_commit_count, 0, 0, 0],
    )
    per_abi_tests.extend(
        [
            Case(
                "Full sub-buffer is extracted",
                changes=extractable_buffer_changes(),
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
            ),
            Case(
                "Full sub-buffer is extracted up to its packet size",
                changes=extractable_buffer_changes(
                    packets={0: make_packet(0, packet_size=128)}
                ),
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
            ),
            Case(
                "Partial sub-buffer is extracted and its packet sizes are patched",
                changes=partial_sub_buffer_changes,
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
            ),
            Case(
                "Committed size which doesn't fit in the content size field fails",
                changes={
                    **partial_sub_buffer_changes,
                    **{"length_content_size": 1},
                },
                expected_returncode=1,
            ),
        ]
    )

    # Each of these changes a single value of the default buffer file, which
    # the first case accepts.
    invalid_header_changes = {
        "Unknown ring buffer mode": {"mode": 2},
        "Unknown word size": {"word_size": 3},
        "Sub-buffer count which isn't a power of two": {"num_subbuf": 3},
        "Sub-buffer size which isn't a power of two": {"subbuf_size": 5000},
        "Buffer size which isn't the size of its sub-buffers": {
            "buf_size": 2 * SUBBUF_SIZE
        },
    }
    for attr in ["commit_hot_array", "buf_wsb_array", "sb_array"]:
        invalid_header_changes["Zero stride of array '{}'".format(attr)] = {
            "stride_{}".format(attr): 0
        }
        invalid_header_changes[
            "Stride of array '{}' smaller than its attribute".format(attr)
        ] = {"stride_{}".format(attr): 7}

    for attr in ["commit_hot_seq", "buf_wsb_id", "sb_array_shmp_offset"]:
        invalid_header_changes[
            "Attribute '{}' which ends past an element of its array".format(attr)
        ] = {attr: ARRAY_ELEMENT_SIZE - WORD_SIZE + 1}

    for attr in WORD_SIZED_ATTRIBUTES + ["content_size", "packet_size"]:
        invalid_header_changes["Unsupported length of attribute '{}'".format(attr)] = {
            "length_{}".format(attr): 3
        }

    for attr in WORD_SIZED_ATTRIBUTES:
        invalid_header_changes[
            "Length of attribute '{}' which isn't the word size".format(attr)
        ] = {"length_{}".format(attr): 4}

    invalid_header_changes["Word size which isn't the length of the attributes"] = {
        "word_size": 4
    }

    for description, changes in invalid_header_changes.items():
        per_abi_tests.append(
            Case("{} fails".format(description), changes=changes, expected_returncode=1)
        )

    # The attribute is the last word of each element of its array.
    attributes_at_end_of_elements = {
        **extractable_buffer_changes(
            packets={i: make_packet(i) for i in range(2)},
            commit_counts=[SUBBUF_SIZE, SUBBUF_SIZE, 0, 0],
            sub_buffer_ids=[1, 0, 2, 3],
        ),
        **{
            "produced": 2 * SUBBUF_SIZE,
            "array_value_offset": ARRAY_ELEMENT_SIZE - WORD_SIZE,
        },
    }
    for attr in ["commit_hot_seq", "buf_wsb_id", "sb_array_shmp_offset"]:
        attributes_at_end_of_elements[attr] = ARRAY_ELEMENT_SIZE - WORD_SIZE

    per_abi_tests.extend(
        [
            Case(
                "Header cut after its common part fails",
                changes={},
                truncate_to=100,
                expected_returncode=1,
            ),
            Case(
                "Sub-buffers smaller than 4096 bytes fail",
                changes={
                    "subbuf_size": SUBBUF_SIZE // 2,
                    "buf_size": NUM_SUBBUF * SUBBUF_SIZE // 2,
                },
                expected_returncode=1,
            ),
            # Only the six attributes which lttng-crash reads as a word of
            # the traced application must have the length of one.
            Case(
                "Packet size attributes which aren't word-sized are patched",
                changes={
                    **partial_sub_buffer_changes,
                    **{"length_content_size": 4, "length_packet_size": 4},
                },
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
            ),
            Case(
                "Attributes at the end of the elements of their array are read",
                changes=attributes_at_end_of_elements,
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [1] * 10 + [0] * 10},
            ),
        ]
    )

    def boundary_cases(
        what: str,
        changes_at: Callable[[int], Dict[str, Any]],
        last_valid_offset: int,
        expected_event_values: Dict[str, List[int]],
    ) -> List[Case]:
        """
        Returns a case which reads `what` at `last_valid_offset`, where it
        ends with the file, and another which reads it one byte further.
        """
        return [
            Case(
                "{} which ends with the file is read".format(what),
                changes=changes_at(last_valid_offset),
                expected_output_files=["metadata", "data"],
                expected_event_values=expected_event_values,
            ),
            Case(
                "{} which ends one byte past the file fails".format(what),
                changes=changes_at(last_valid_offset + 1),
                expected_returncode=1,
            ),
        ]

    # The last word of the file, in the data area of the reader, holds the
    # produced counter of an extractable buffer.
    produced_counter_in_last_word = {
        **extractable_buffer_changes(),
        "sub_buffer_words": {
            READER_DATA_AREA_INDEX: [(SUBBUF_SIZE - WORD_SIZE, SUBBUF_SIZE)]
        },
    }
    per_abi_tests += boundary_cases(
        "Produced counter",
        lambda offset: {**produced_counter_in_last_word, "prod_offset": offset},
        last_valid_offset=FILE_SIZE - WORD_SIZE,
        expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
    )

    # Only the data area of the reader holds a packet, so its events show
    # that lttng-crash reads the data at the offset of backend sub-buffer 0.
    reader_data_area_packet = extractable_buffer_changes(
        packets={READER_DATA_AREA_INDEX: make_packet(READER_DATA_AREA_INDEX)}
    )
    reader_data_area_offset = data_area_offset(READER_DATA_AREA_INDEX)
    per_abi_tests += boundary_cases(
        "Sub-buffer data",
        lambda offset: {**reader_data_area_packet, "sub_buffer_data_offsets": [offset]},
        last_valid_offset=reader_data_area_offset,
        expected_event_values={OUTPUT_DIR_TRACE: [READER_DATA_AREA_INDEX] * 10},
    )
    per_abi_tests.append(
        Case(
            "Sub-buffer data past the mmap length fails",
            changes={
                **reader_data_area_packet,
                "sub_buffer_data_offsets": [reader_data_area_offset],
                # The mapping ends where the data area of the reader starts.
                "mmap_length": reader_data_area_offset,
            },
            expected_returncode=1,
        )
    )

    # lttng-crash finds the data of writer sub-buffer 0 (the only one to
    # extract) through its backend sub-buffer ID, the offset of the backend
    # pages structure of that sub-buffer, and the data offset (`p`) of that
    # structure. Each change below makes one of those out of bounds.
    invalid_body_changes = {
        # The ID of `buf_wsb[0]` selects an element of `sb_array`.
        "Sub-buffer ID past the end of sb_array": {"sub_buffer_ids": [U64_MAX]},
        # `sb_array[0]` gives the offset of the backend pages.
        "Backend pages which start at the end of the file": {
            "backend_pages_offsets": [FILE_SIZE]
        },
        "Backend pages offset of all ones": {"backend_pages_offsets": [U64_MAX]},
        # The `p` member of the backend pages gives the offset of the data.
        "Sub-buffer data offset of all ones": {"sub_buffer_data_offsets": [U64_MAX]},
        # Adding the sub-buffer size wraps to an offset which looks valid.
        "Sub-buffer data offset which wraps around": {
            "sub_buffer_data_offsets": [2**64 - SUBBUF_SIZE // 2]
        },
    }
    for description, changes in invalid_body_changes.items():
        per_abi_tests.append(
            Case(
                "{} fails".format(description),
                changes={**extractable_buffer_changes(), **changes},
                expected_returncode=1,
            )
        )

    def two_sub_buffers_changes(
        data_offsets: List[int], sub_buffer_ids: Optional[List[int]] = None
    ) -> Dict[str, Any]:
        """
        Returns the changes which make lttng-crash extract writer
        sub-buffer 0, then writer sub-buffer 1. By default, writer
        sub-buffer N uses backend sub-buffer N.

        `data_offsets[N]` is where the data of backend sub-buffer N
        starts in the file. The other backend sub-buffers keep their own
        data area.
        """
        return {
            **extractable_buffer_changes(
                packets={i: make_packet(i) for i in range(2)},
                commit_counts=[SUBBUF_SIZE, SUBBUF_SIZE, 0, 0],
                sub_buffer_ids=sub_buffer_ids,
            ),
            **{
                "produced": 2 * SUBBUF_SIZE,
                "sub_buffer_data_offsets": data_offsets
                + [
                    data_area_offset(i)
                    for i in range(len(data_offsets), DATA_AREA_COUNT)
                ],
            },
        }

    # The data of each backend sub-buffer is extracted at most once.
    shared_data_changes = {
        "Writer sub-buffers which share a backend sub-buffer": two_sub_buffers_changes(
            [data_area_offset(0)], sub_buffer_ids=[0, 0, 2, 3]
        ),
        "Backend sub-buffer data which starts within extracted data": two_sub_buffers_changes(
            [data_area_offset(0), data_area_offset(1) - 1]
        ),
        "Backend sub-buffer data which ends within extracted data": two_sub_buffers_changes(
            [data_area_offset(1), data_area_offset(0) + 1]
        ),
    }
    for description, changes in shared_data_changes.items():
        per_abi_tests.append(
            Case(
                "{} fails".format(description),
                changes=changes,
                expected_returncode=1,
            )
        )

    # A sub-buffer index which is out of range can still select an element
    # of `sb_array` within the file, here one which leads to data area 1.
    out_of_range_index_changes = extractable_buffer_changes(
        packets={1: make_packet(1)}, sub_buffer_ids=[DATA_AREA_COUNT, 1, 2, 3]
    )
    out_of_range_index_changes["backend_pages_offsets"].append(
        BACKEND_PAGES_OFFSET + ARRAY_ELEMENT_SIZE * DATA_AREA_COUNT
    )
    out_of_range_index_changes["sub_buffer_data_offsets"].append(data_area_offset(1))

    per_abi_tests.extend(
        [
            Case(
                "Backend sub-buffer data which ends where extracted data starts is extracted",
                changes=two_sub_buffers_changes(
                    [data_area_offset(1), data_area_offset(0)]
                ),
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [1] * 10 + [0] * 10},
            ),
            Case(
                "Sub-buffer index of the reader's backend sub-buffer is extracted",
                changes=extractable_buffer_changes(
                    packets={
                        READER_DATA_AREA_INDEX: make_packet(READER_DATA_AREA_INDEX)
                    },
                    sub_buffer_ids=[READER_DATA_AREA_INDEX, 0, 2, 3],
                ),
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [READER_DATA_AREA_INDEX] * 10},
            ),
            Case(
                "Sub-buffer index past the backend sub-buffers fails",
                changes=out_of_range_index_changes,
                expected_returncode=1,
            ),
        ]
    )

    four_packets = {i: make_packet(i) for i in range(4)}
    # The producer has lapped the buffer: the oldest sub-buffer is the second.
    lapped_buffer_configuration = {
        **extractable_buffer_changes(
            packets=four_packets,
            commit_counts=[2 * SUBBUF_SIZE, SUBBUF_SIZE, SUBBUF_SIZE, SUBBUF_SIZE],
        ),
        **{"produced": 5 * SUBBUF_SIZE},
    }
    # The counters of a 32-bit tracer wrap between the third and first sub-buffers.
    wrapping_counters_configuration = {
        **extractable_buffer_changes(
            packets=four_packets,
            commit_counts=[SUBBUF_SIZE, 0, 0x40000000, 0x40000000],
        ),
        **{
            "word_size": 4,
            "consumed": 2**32 - 2 * SUBBUF_SIZE,
            "produced": SUBBUF_SIZE,
        },
    }
    for attr in WORD_SIZED_ATTRIBUTES:
        wrapping_counters_configuration["length_{}".format(attr)] = 4

    per_abi_tests.extend(
        [
            Case(
                "Sub-buffers exchanged with the reader's are extracted in writer order",
                changes={
                    **extractable_buffer_changes(
                        packets=four_packets,
                        commit_counts=[SUBBUF_SIZE, SUBBUF_SIZE, 0, 0],
                        # The upper half of an ID isn't part of the index.
                        sub_buffer_ids=[1 | 1 << 32 | 3 << 33, 0, 2, 3],
                    ),
                    **{"produced": 2 * SUBBUF_SIZE},
                },
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [1] * 10 + [0] * 10},
            ),
            Case(
                "Overwrite mode pushes the consumed counter of a lapped buffer",
                changes=lapped_buffer_configuration,
                expected_output_files=["metadata", "data"],
                expected_event_values={
                    OUTPUT_DIR_TRACE: [1] * 10 + [2] * 10 + [3] * 10 + [0] * 10
                },
            ),
            Case(
                "Discard mode with the counters of a lapped buffer fails",
                changes={**lapped_buffer_configuration, **{"mode": 1}},
                expected_returncode=1,
            ),
            Case(
                "32-bit counters which wrap are extracted",
                changes=wrapping_counters_configuration,
                expected_output_files=["metadata", "data"],
                expected_event_values={
                    OUTPUT_DIR_TRACE: [2] * 10 + [3] * 10 + [0] * 10
                },
            ),
        ]
    )

    for byte_order in ByteOrder:
        per_abi_tests.extend(
            [
                Case(
                    "Full sub-buffer of a {}-endian buffer file is extracted".format(
                        byte_order.value
                    ),
                    changes=extractable_buffer_changes(),
                    expected_output_files=["metadata", "data"],
                    expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
                    byte_order=byte_order,
                ),
                Case(
                    "Partial sub-buffer of a {}-endian buffer file is extracted and patched".format(
                        byte_order.value
                    ),
                    changes=partial_sub_buffer_changes,
                    expected_output_files=["metadata", "data"],
                    expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
                    byte_order=byte_order,
                ),
            ]
        )

    per_abi_tests.append(
        Case(
            "File which isn't a buffer file is skipped",
            changes=extractable_buffer_changes(),
            expected_output_files=["metadata", "data"],
            expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
            extra_buffer_files={"other": bytes(64)},
        )
    )

    abi_versions = [(0, 0), (1, 0)]

    for per_abi_test_case in per_abi_tests:
        for major, minor in abi_versions:
            test_case = copy.deepcopy(per_abi_test_case)
            # Update the major, minor, and description
            test_case.description = "[ABI {}_{}] {}".format(
                major, minor, test_case.description
            )
            if "major" not in test_case.changes:
                test_case.changes["major"] = major

            if "minor" not in test_case.changes:
                test_case.changes["minor"] = minor

            tests.append(test_case)

    for major, minor in abi_versions:
        abi = {"major": major, "minor": minor}

        tests.append(
            Case(
                "[ABI {}_{}] Buffer file which fails next to one which is extracted".format(
                    major, minor
                ),
                changes={**extractable_buffer_changes(), **abi},
                expected_returncode=1,
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
                extra_buffer_files={
                    "bad": generate_buffer_file({**abi, **{"mmap_length": 65536}})
                },
            )
        )

    # A discard mode ring buffer only has a reader sub-buffer, and therefore
    # sub-buffer IDs of which the upper half isn't part of the index, since
    # the crash ABI 1.0.
    discard_mode_configuration = {
        **extractable_buffer_changes(sub_buffer_ids=[1 << 32, 1, 2, 3]),
        **{"mode": 1},
    }
    tests.extend(
        [
            Case(
                "[ABI 0_0] Discard mode sub-buffer ID with upper bits fails",
                changes={**discard_mode_configuration, **{"major": 0, "minor": 0}},
                expected_returncode=1,
            ),
            Case(
                "[ABI 1_0] Discard mode sub-buffer ID with upper bits is masked",
                changes={**discard_mode_configuration, **{"major": 1, "minor": 0}},
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [0] * 10},
            ),
        ]
    )

    # Without a reader sub-buffer, the last data area isn't a backend
    # sub-buffer.
    discard_mode_reader_index_configuration = {
        **extractable_buffer_changes(
            packets={READER_DATA_AREA_INDEX: make_packet(READER_DATA_AREA_INDEX)},
            sub_buffer_ids=[READER_DATA_AREA_INDEX, 0, 2, 3],
        ),
        **{"mode": 1},
    }
    tests.extend(
        [
            Case(
                "[ABI 0_0] Discard mode sub-buffer index of the reader's backend sub-buffer fails",
                changes={
                    **discard_mode_reader_index_configuration,
                    **{"major": 0, "minor": 0},
                },
                expected_returncode=1,
            ),
            Case(
                "[ABI 1_0] Discard mode sub-buffer index of the reader's backend sub-buffer is extracted",
                changes={
                    **discard_mode_reader_index_configuration,
                    **{"major": 1, "minor": 0},
                },
                expected_output_files=["metadata", "data"],
                expected_event_values={OUTPUT_DIR_TRACE: [READER_DATA_AREA_INDEX] * 10},
            ),
        ]
    )

    tap = lttngtest.TapGenerator(len(tests))
    for idx, test_case in enumerate(tests):
        with tap.case(test_case.description):
            try:
                with lttngtest.test_environment(
                    with_sessiond=False, log=tap.diagnostic
                ) as test_env:
                    logging.info(
                        "Starting test {}/{} - {}".format(
                            idx + 1, len(tests), test_case.description
                        )
                    )
                    test(tap, test_env, test_case)
            except Exception as e:
                logging.exception("Unhandled exception")
                raise e

    sys.exit(0 if tap.is_successful else 1)

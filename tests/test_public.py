"""Public contract tests for the CoE mailbox handler."""

from __future__ import annotations

import pytest

from ecatmbox import (
    MailboxError,
    PolicyError,
    encode_summary,
    new_mailbox,
    parse_datagram,
    parse_policy,
    run_mailbox,
    submit,
)


def line(counter, command, index="2000", sub="00", size=0, toggle=0, payload="-"):
    return "coe 0 %d %s %s %s %d %d %s" % (
        counter, command, index, sub, size, toggle, payload
    )


def test_datagram_fields_and_canonical_encoding() -> None:
    datagram = parse_datagram("coe 0 1 init 2000 00 2 0 0102")
    assert (
        datagram.channel,
        datagram.counter,
        datagram.command,
        datagram.index,
        datagram.subindex,
        datagram.size,
        datagram.toggle,
        datagram.payload,
    ) == (0, 1, "init", 0x2000, 0x00, 2, 0, b"\x01\x02")
    for bad in (
        "coe 0 1 init 200a 00 2 0 0102",
        "coe 0 1 init 2000 00 2 0 010A",
        "coe 0 1 init 2000 00 2 0 010",
        "coe 0 1 read 2000 00 2 0 0102",
        "coe 2 1 init 2000 00 2 0 0102",
        "coe 0 1 init 2000 0 2 0 0102",
    ):
        with pytest.raises(MailboxError):
            parse_datagram(bad)
    with pytest.raises(PolicyError):
        parse_policy("allow 2000 00 read extra")


def test_object_access_direction_is_enforced() -> None:
    policy = parse_policy("allow 2000 00 read\nmax_transfer 64")
    state = new_mailbox()
    read = submit(state, parse_datagram(line(1, "init")), policy)
    assert read.action == "accept"
    write = submit(state, parse_datagram(line(2, "init", size=2, payload="0102")), policy)
    assert write.action == "reject"
    other = submit(state, parse_datagram(line(3, "init", index="2001")), policy)
    assert other.action == "reject"
    assert (state.accepted, state.rejected) == (1, 2)


def test_expedited_boundary_and_segmented_start() -> None:
    policy = parse_policy("allow 2000 00 write\nmax_transfer 64")
    state = new_mailbox()
    expedited = submit(
        state, parse_datagram(line(1, "init", size=4, payload="01020304")), policy
    )
    assert expedited.action == "accept"
    assert (state.completed, len(state.pending)) == (1, 0)
    started = submit(state, parse_datagram(line(2, "init", size=8)), policy)
    assert started.action == "accept"
    assert len(state.pending) == 1
    mismatch = submit(
        state, parse_datagram(line(3, "init", size=5, payload="0102")), policy
    )
    assert mismatch.action == "reject"


def test_segment_toggle_sequence_and_overrun() -> None:
    policy = parse_policy("allow 2000 00 write\nmax_transfer 64")
    state = new_mailbox()
    submit(state, parse_datagram(line(1, "init", size=8)), policy)
    first = submit(state, parse_datagram(line(2, "segment", toggle=1, payload="0102")), policy)
    second = submit(state, parse_datagram(line(3, "segment", toggle=0, payload="0304")), policy)
    wrong = submit(state, parse_datagram(line(4, "segment", toggle=0, payload="0506")), policy)
    over = submit(
        state, parse_datagram(line(5, "segment", toggle=1, payload="0506070809")), policy
    )
    rest = submit(
        state, parse_datagram(line(6, "segment", toggle=1, payload="05060708")), policy
    )
    assert [event.action for event in (first, second, wrong, over, rest)] == [
        "accept",
        "accept",
        "reject",
        "reject",
        "accept",
    ]
    assert state.completed == 1
    assert state.pending == {}


def test_duplicate_init_abort_and_summary() -> None:
    policy = parse_policy("allow 2000 00 write\nmax_transfer 64")
    lines = [
        line(1, "init", size=8),
        line(2, "segment", toggle=1, payload="0102"),
        line(3, "init", size=8),
        line(4, "segment", toggle=0, payload="0304"),
        line(5, "abort"),
        line(6, "init", size=8),
        line(7, "abort"),
        line(8, "init", size=8),
    ]
    report = run_mailbox(lines, policy)
    assert [event.action for event in report.events] == [
        "accept",
        "accept",
        "reject",
        "accept",
        "accept",
        "accept",
        "accept",
        "accept",
    ]
    assert (
        encode_summary(report)
        == "accepted=7 rejected=1 completed=0 aborted=2 pending=1"
    )
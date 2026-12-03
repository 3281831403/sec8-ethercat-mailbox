"""EtherCAT CoE mailbox reassembly and object dictionary policy.

A mailbox datagram is handled in four stages: datagram parsing, mailbox
header checks, object authorization, and the segmented transfer machine.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

COMMANDS = ("init", "segment", "abort")
INDEX = re.compile(r"[0-9A-F]{4}\Z")
SUBINDEX = re.compile(r"[0-9A-F]{2}\Z")
PAYLOAD = re.compile(r"[0-9a-f]*\Z")
DECIMAL = re.compile(r"(0|[1-9][0-9]*)\Z")
DIRECTIONS = ("read", "write")


class MailboxError(ValueError):
    """Raised when a mailbox datagram cannot be decoded."""


class PolicyError(ValueError):
    """Raised when the object dictionary policy is malformed."""


@dataclass(frozen=True)
class Datagram:
    channel: int
    counter: int
    command: str
    index: int
    subindex: int
    size: int
    toggle: int
    payload: bytes


@dataclass(frozen=True)
class Event:
    action: str
    command: str
    index: int
    subindex: int
    reason: str = ""


@dataclass
class Pending:
    total: int
    received: int
    next_toggle: int


@dataclass
class Mailbox:
    pending: dict = field(default_factory=dict)
    last_counter: dict = field(default_factory=dict)
    accepted: int = 0
    rejected: int = 0
    completed: int = 0
    aborted: int = 0


@dataclass(frozen=True)
class Policy:
    access: tuple
    max_transfer: int = 2048


@dataclass(frozen=True)
class Report:
    events: tuple
    accepted: int
    rejected: int
    completed: int
    aborted: int
    pending: int


def parse_datagram(text):
    """Parse one canonical CoE mailbox datagram."""
    if not isinstance(text, str):
        raise MailboxError("datagram must be text")
    parts = text.split()
    if len(parts) != 9:
        raise MailboxError("a datagram carries nine fields")
    (mbx, channel_text, counter_text, command, index_text, sub_text,
     size_text, toggle_text, payload_text) = parts
    if mbx != "coe":
        raise MailboxError("only CoE mailbox datagrams are handled")
    if not DECIMAL.match(channel_text) or int(channel_text) not in (0, 1):
        raise MailboxError("channel is zero or one")
    if not DECIMAL.match(counter_text):
        raise MailboxError("counter must be a canonical decimal")
    counter = int(counter_text)
    if not 0 <= counter <= 255:
        raise MailboxError("counter is out of range")
    if command not in COMMANDS:
        raise MailboxError("unknown command: %s" % command)
    if not INDEX.match(index_text) or not SUBINDEX.match(sub_text):
        raise MailboxError("index and subindex are uppercase hex digits")
    if not DECIMAL.match(size_text):
        raise MailboxError("size must be a canonical decimal")
    size = int(size_text)
    if not 0 <= size <= 2048:
        raise MailboxError("size is out of range")
    if toggle_text not in ("0", "1"):
        raise MailboxError("toggle is zero or one")
    if payload_text == "-":
        payload = b""
    else:
        if not PAYLOAD.match(payload_text):
            raise MailboxError("payload must be lowercase hex")
        if len(payload_text) % 2:
            raise MailboxError("payload must hold whole bytes")
        payload = bytes.fromhex(payload_text)
        if len(payload) > 32:
            raise MailboxError("payload is too long for one datagram")
    return Datagram(
        channel=int(channel_text),
        counter=counter,
        command=command,
        index=int(index_text, 16),
        subindex=int(sub_text, 16),
        size=size,
        toggle=int(toggle_text),
        payload=payload,
    )


def parse_policy(text):
    """Parse the object dictionary policy."""
    if not isinstance(text, str):
        raise PolicyError("policy must be text")
    access = []
    max_transfer = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        keyword = parts[0]
        if keyword == "allow":
            if len(parts) != 4:
                raise PolicyError("allow needs an index, a subindex and a direction")
            if not INDEX.match(parts[1]) or not SUBINDEX.match(parts[2]):
                raise PolicyError("object identifiers are uppercase hex digits")
            if parts[3] not in DIRECTIONS:
                raise PolicyError("direction must be read or write")
            access.append((int(parts[1], 16), int(parts[2], 16), parts[3]))
            continue
        if keyword != "max_transfer":
            raise PolicyError("unknown policy keyword: %s" % keyword)
        if len(parts) != 2:
            raise PolicyError("max_transfer takes one value")
        if max_transfer is not None:
            raise PolicyError("duplicate max_transfer line")
        if not DECIMAL.match(parts[1]):
            raise PolicyError("max_transfer must be a canonical decimal")
        max_transfer = int(parts[1])
        if not 0 <= max_transfer <= 2048:
            raise PolicyError("max_transfer is out of range")
    return Policy(
        access=tuple(access),
        max_transfer=2048 if max_transfer is None else max_transfer,
    )


def new_mailbox():
    """Return a fresh mailbox state."""
    return Mailbox()


def _allowed(policy, index, subindex, direction):
    return (index, subindex, direction) in policy.access


def _reject(state, datagram, reason):
    state.rejected += 1
    return Event(
        action="reject", command=datagram.command, index=datagram.index,
        subindex=datagram.subindex, reason=reason,
    )


def _accept(state, datagram, reason=""):
    state.accepted += 1
    return Event(
        action="accept", command=datagram.command, index=datagram.index,
        subindex=datagram.subindex, reason=reason,
    )


def submit(state, datagram, policy):
    """Run one datagram through the mailbox pipeline."""
    if not isinstance(state, Mailbox):
        raise MailboxError("submit needs a mailbox state")
    if not isinstance(policy, Policy):
        raise MailboxError("submit needs a policy")
    if datagram.channel != 0:
        return _reject(state, datagram, "slave responses are not requests")
    last = state.last_counter.get(datagram.channel)
    if last is not None and datagram.counter == last:
        return _reject(state, datagram, "counter repeats the last accepted one")
    key = (datagram.index, datagram.subindex)
    if datagram.command == "init":
        if datagram.payload:
            direction = "write"
            if datagram.size != len(datagram.payload):
                return _reject(state, datagram, "expedited size does not match the payload")
            if datagram.size > 4:
                return _reject(state, datagram, "sizes above four need a segmented transfer")
        elif datagram.size == 0:
            direction = "read"
        elif datagram.size > 4:
            direction = "write"
        else:
            return _reject(state, datagram, "sizes one to four need expedited data")
        if not _allowed(policy, datagram.index, datagram.subindex, direction):
            return _reject(state, datagram, "object access is not permitted")
        if datagram.payload or direction == "read":
            state.last_counter[datagram.channel] = datagram.counter
            state.completed += 1
            return _accept(state, datagram, "transfer completed")
        if datagram.size > policy.max_transfer:
            return _reject(state, datagram, "transfer exceeds the policy limit")
        if key in state.pending:
            return _reject(state, datagram, "a transfer is already in progress")
        state.pending[key] = Pending(
            total=datagram.size, received=0, next_toggle=1
        )
        state.last_counter[datagram.channel] = datagram.counter
        return _accept(state, datagram, "segmented transfer started")
    if datagram.command == "segment":
        pending = state.pending.get(key)
        if pending is None:
            return _reject(state, datagram, "no transfer is in progress")
        if datagram.toggle != pending.next_toggle:
            return _reject(state, datagram, "segment toggle is out of sequence")
        if not datagram.payload:
            return _reject(state, datagram, "a segment carries data")
        if pending.received + len(datagram.payload) > pending.total:
            return _reject(state, datagram, "segment overruns the declared size")
        pending.received += len(datagram.payload)
        pending.next_toggle ^= 1
        state.last_counter[datagram.channel] = datagram.counter
        if pending.received == pending.total:
            del state.pending[key]
            state.completed += 1
            return _accept(state, datagram, "segmented transfer completed")
        return _accept(state, datagram, "segment accepted")
    pending = state.pending.get(key)
    if pending is None:
        return _reject(state, datagram, "no transfer is in progress")
    del state.pending[key]
    state.aborted += 1
    state.last_counter[datagram.channel] = datagram.counter
    return _accept(state, datagram, "transfer aborted")


def run_mailbox(lines, policy):
    """Parse and submit a whole mailbox stream."""
    policy_doc = policy if isinstance(policy, Policy) else parse_policy(policy)
    state = new_mailbox()
    events = []
    for line in lines:
        events.append(submit(state, parse_datagram(line), policy_doc))
    return Report(
        events=tuple(events),
        accepted=state.accepted,
        rejected=state.rejected,
        completed=state.completed,
        aborted=state.aborted,
        pending=len(state.pending),
    )


def encode_summary(report):
    """Render the mailbox summary as one stable line."""
    return "accepted=%d rejected=%d completed=%d aborted=%d pending=%d" % (
        report.accepted,
        report.rejected,
        report.completed,
        report.aborted,
        report.pending,
    )


def format_events(report):
    """Render each mailbox event as one line."""
    return "\n".join(
        "cmd=%s object=%04X/%02X action=%s reason=%s"
        % (event.command, event.index, event.subindex, event.action, event.reason)
        for event in report.events
    )


__all__ = [
    "Datagram",
    "Event",
    "Mailbox",
    "MailboxError",
    "Pending",
    "Policy",
    "PolicyError",
    "Report",
    "encode_summary",
    "format_events",
    "new_mailbox",
    "parse_datagram",
    "parse_policy",
    "run_mailbox",
    "submit",
]
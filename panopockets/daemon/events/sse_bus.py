"""Lane-9 bounded per-client SSE bus with Last-Event-ID replay and generation fencing."""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
from collections import deque
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class SSEEvent:
    """Single sequenced SSE event stamped with principal and session_generation."""

    id: int
    event_type: str
    data: dict[str, Any]
    principal_id: str | None
    session_generation: int
    created_at: datetime

    def format_sse(self) -> str:
        payload = {
            **self.data,
            "type": self.event_type,
            "session_generation": self.session_generation,
            "sessionGeneration": self.session_generation,
        }
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, default=str)
        return f"id: {self.id}\nevent: {self.event_type}\ndata: {encoded}\n\n"


class SSESubscription:
    """Bounded per-client SSE subscription queue (maxsize=256 default)."""

    def __init__(
        self,
        *,
        principal_id: str | None,
        session_generation: int,
        max_queue_size: int = 256,
    ) -> None:
        self.principal_id = principal_id
        self.session_generation = session_generation
        self.max_queue_size = max_queue_size
        self.queue: asyncio.Queue[SSEEvent | None] = asyncio.Queue(maxsize=max_queue_size)
        self.dropped_count = 0
        self.resync_required = False
        self.closed = False

    def matches(self, event: SSEEvent) -> bool:
        if (
            self.principal_id is not None
            and event.principal_id is not None
            and event.principal_id != self.principal_id
        ):
            return False
        return event.session_generation == 0 or event.session_generation == self.session_generation

    def enqueue_nonblocking(self, event: SSEEvent, *, latest_event_id: int) -> None:
        """Push event without ever blocking producer; drop oldest & mark resync if full."""
        if self.closed:
            return
        try:
            self.queue.put_nowait(event)
        except asyncio.QueueFull:
            # Drop oldest queued item so producers never backpressure.
            try:
                self.queue.get_nowait()
                self.dropped_count += 1
            except asyncio.QueueEmpty:
                pass
            self.resync_required = True
            self._last_resync_cursor = latest_event_id
            try:
                self.queue.put_nowait(event)
            except asyncio.QueueFull:
                self.dropped_count += 1

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.queue.put_nowait(None)
        except asyncio.QueueFull:
            with contextlib.suppress(asyncio.QueueEmpty):
                self.queue.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                self.queue.put_nowait(None)

    async def get(self) -> SSEEvent | None:
        if self.closed and self.queue.empty():
            return None
        if self.resync_required:
            self.resync_required = False
            latest_id = getattr(self, "_last_resync_cursor", 0)
            return SSEEvent(
                id=latest_id,
                event_type="stream.resync",
                data={
                    "reason": "slow_consumer_or_buffer_evicted",
                    "dropped_count": self.dropped_count,
                    "latest_event_id": latest_id,
                },
                principal_id=self.principal_id,
                session_generation=self.session_generation,
                created_at=datetime.now(UTC),
            )
        return await self.queue.get()

    async def iter_frames(self, *, max_events: int | None = None) -> AsyncIterator[str]:
        sent = 0
        while True:
            evt = await self.get()
            if evt is None:
                return
            yield evt.format_sse()
            sent += 1
            if max_events is not None and sent >= max_events:
                return


class SSEBus:
    """Thread-safe ring-buffered SSE pub/sub enforcing bounded queues and generation fencing."""

    def __init__(
        self,
        *,
        max_queue_size: int = 256,
        ring_buffer_size: int = 1024,
    ) -> None:
        if max_queue_size < 1 or ring_buffer_size < 1:
            raise ValueError("max_queue_size and ring_buffer_size must be >= 1")
        self._max_queue_size = max_queue_size
        self._ring: deque[SSEEvent] = deque(maxlen=ring_buffer_size)
        self._next_seq = 1
        self._subscribers: set[SSESubscription] = set()
        self._lock = threading.Lock()

    @property
    def latest_event_id(self) -> int:
        with self._lock:
            return self._next_seq - 1

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def publish(
        self,
        event_type: str,
        data: dict[str, Any],
        *,
        principal_id: str | None = None,
        session_generation: int = 0,
    ) -> SSEEvent:
        """Append event to ring buffer and fan out non-blockingly to matching subscribers."""
        with self._lock:
            seq = self._next_seq
            self._next_seq += 1
            event = SSEEvent(
                id=seq,
                event_type=event_type,
                data=dict(data),
                principal_id=principal_id,
                session_generation=session_generation,
                created_at=datetime.now(UTC),
            )
            self._ring.append(event)
            subs = list(self._subscribers)

        for sub in subs:
            if sub.closed:
                continue
            if sub.matches(event):
                sub.enqueue_nonblocking(event, latest_event_id=seq)
        return event

    def subscribe(
        self,
        *,
        principal_id: str | None = None,
        session_generation: int = 0,
        last_event_id: str | None = None,
    ) -> SSESubscription:
        """Create a bounded subscription and replay matching events after last_event_id."""
        sub = SSESubscription(
            principal_id=principal_id,
            session_generation=session_generation,
            max_queue_size=self._max_queue_size,
        )
        replay_after: int | None = None
        if last_event_id is not None and last_event_id.strip():
            try:
                replay_after = int(last_event_id.strip())
            except ValueError:
                replay_after = None

        with self._lock:
            ring_snapshot = list(self._ring)
            latest_id = self._next_seq - 1
            self._subscribers.add(sub)

        if replay_after is not None:
            if ring_snapshot and replay_after < (ring_snapshot[0].id - 1):
                sub.resync_required = True
                sub._last_resync_cursor = latest_id
            for evt in ring_snapshot:
                if evt.id > replay_after and sub.matches(evt):
                    sub.enqueue_nonblocking(evt, latest_event_id=latest_id)
        return sub

    def unsubscribe(self, sub: SSESubscription) -> None:
        sub.close()
        with self._lock:
            self._subscribers.discard(sub)

    def invalidate_generation(self, min_valid_generation: int) -> int:
        """Close all subscriptions belonging to older generations and purge old ring entries."""
        closed_count = 0
        with self._lock:
            to_close = [
                s for s in self._subscribers if s.session_generation < min_valid_generation
            ]
            for sub in to_close:
                self._subscribers.discard(sub)
                closed_count += 1
            # Remove prior-generation user events from replay buffer to prevent cross-user replay.
            retained = [
                evt
                for evt in self._ring
                if evt.session_generation == 0 or evt.session_generation >= min_valid_generation
            ]
            self._ring.clear()
            self._ring.extend(retained)

        for sub in to_close:
            sub.close()
        return closed_count

    def close_all(self) -> None:
        with self._lock:
            subs = list(self._subscribers)
            self._subscribers.clear()
        for sub in subs:
            sub.close()

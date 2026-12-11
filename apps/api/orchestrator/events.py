from __future__ import annotations

import asyncio
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Set

from fastapi import WebSocket


class EventBus:
    """In-process pub/sub event bus fanning out structured OxHunter telemetry to WebSocket subscribers."""

    def __init__(self, history_size: int = 200) -> None:
        self._connections: Dict[str, Set[WebSocket]] = defaultdict(set)
        self._history: Dict[str, Deque[Dict[str, Any]]] = defaultdict(lambda: deque(maxlen=history_size))
        self._lock = asyncio.Lock()

    async def connect(self, engagement_id: str, websocket: WebSocket, replay_recent: int = 20) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections[engagement_id].add(websocket)
            recent = list(self._history[engagement_id])[-replay_recent:] if replay_recent > 0 else []
        for evt in recent:
            try:
                await websocket.send_json(evt)
            except Exception:
                await self.disconnect(engagement_id, websocket)
                break

    async def disconnect(self, engagement_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            conns = self._connections.get(engagement_id)
            if conns and websocket in conns:
                conns.discard(websocket)

    async def publish(
        self,
        engagement_id: str,
        event_type: str,
        payload: Dict[str, Any],
        run_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        envelope = {
            "event_id": str(uuid.uuid4()),
            "type": event_type,
            "engagement_id": engagement_id,
            "run_id": run_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
        }
        async with self._lock:
            self._history[engagement_id].append(envelope)
            targets = list(self._connections.get(engagement_id, set()))

        stale: List[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(envelope)
            except Exception:
                stale.append(ws)

        if stale:
            async with self._lock:
                for ws in stale:
                    self._connections[engagement_id].discard(ws)

        return envelope

    def get_recent_events(self, engagement_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        return list(self._history.get(engagement_id, deque()))[-limit:]

    def clear_history(self, engagement_id: Optional[str] = None) -> None:
        if engagement_id:
            self._history.pop(engagement_id, None)
        else:
            self._history.clear()


event_bus = EventBus()

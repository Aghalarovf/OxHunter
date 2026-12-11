from __future__ import annotations

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from orchestrator.events import event_bus

router = APIRouter(tags=["websocket"])


@router.websocket("/ws/engagements/{engagement_id}")
async def engagement_events_ws(websocket: WebSocket, engagement_id: str) -> None:
    await event_bus.connect(engagement_id, websocket, replay_recent=25)
    try:
        while True:
            msg = await websocket.receive_text()
            if msg.strip().lower() == "ping":
                await websocket.send_json({"type": "pong", "engagement_id": engagement_id})
    except WebSocketDisconnect:
        await event_bus.disconnect(engagement_id, websocket)
    except Exception:
        await event_bus.disconnect(engagement_id, websocket)

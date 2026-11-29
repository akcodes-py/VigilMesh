from datetime import datetime, timezone

from fastapi import WebSocket


class ConnectionManager:
    """Lightweight WebSocket broadcast manager for live VigilMesh security events."""

    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast_event(self, event: dict) -> None:
        """Broadcast an event to all connected clients, pruning dead sockets."""
        if not self.active_connections:
            return
        payload = {"timestamp": datetime.now(timezone.utc).isoformat(), **event}
        for ws in list(self.active_connections):
            try:
                await ws.send_json(payload)
            except Exception:
                self.disconnect(ws)


stream_manager = ConnectionManager()

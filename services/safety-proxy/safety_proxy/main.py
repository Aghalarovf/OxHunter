"""Entrypoint launching both the Proxy Engine (port 8888) and Control API (port 8889)."""
from __future__ import annotations

import asyncio
import logging
import signal
import sys

import uvicorn

from .config import ProxyConfig
from .control_api import create_control_app
from .engine import SafetyGatewayEngine
from .proxy_server import AsyncSafetyProxyServer


async def serve(config: ProxyConfig | None = None) -> None:
    cfg = config or ProxyConfig.from_env()
    logging.basicConfig(
        level=getattr(logging, cfg.log_level, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    engine = SafetyGatewayEngine(config=cfg)
    proxy_server = AsyncSafetyProxyServer(engine=engine)
    control_app = create_control_app(engine=engine)

    await proxy_server.start(cfg.proxy_host, cfg.proxy_port)

    uv_config = uvicorn.Config(
        app=control_app,
        host=cfg.control_host,
        port=cfg.control_port,
        log_level=cfg.log_level.lower(),
        access_log=False,
    )
    uv_server = uvicorn.Server(uv_config)

    stop_event = asyncio.Event()

    def _request_shutdown() -> None:
        uv_server.should_exit = True
        stop_event.set()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_shutdown)
        except NotImplementedError:
            pass

    try:
        await uv_server.serve()
    finally:
        await proxy_server.stop()


def main() -> int:
    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())

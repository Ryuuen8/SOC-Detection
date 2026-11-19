from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger("siem.syslog")
RAW_EVENT_STREAM = "stream:raw_events"


class SyslogCollector:
    def __init__(self, redis_client: Any, max_line_bytes: int = 1_048_576):
        self.redis = redis_client
        self.max_line_bytes = max_line_bytes
        self.tasks: set[asyncio.Task] = set()

    async def publish(self, data: bytes, transport: str, peer_ip: str | None) -> None:
        if len(data) > self.max_line_bytes:
            logger.warning("Moving oversized Syslog message (%d bytes) to the dead-letter stream", len(data))
            await self.redis.xadd("stream:dlq", {"source_stream": "syslog", "source_id": "", "payload": data.decode("utf-8", errors="replace"), "error": f"Syslog record exceeds {self.max_line_bytes} bytes"})
            return
        envelope = {"transport": transport, "peer_ip": peer_ip, "received_at": datetime.now(timezone.utc).isoformat(), "raw": data.decode("utf-8", errors="replace")}
        payload = json.dumps(envelope, separators=(",", ":"))
        for attempt in range(4):
            try:
                await self.redis.xadd(RAW_EVENT_STREAM, {"payload": payload})
                return
            except Exception:
                if attempt == 3:
                    logger.exception("Could not publish Syslog record to Redis Stream")
                else:
                    await asyncio.sleep(0.1 * (2**attempt))

    def schedule(self, data: bytes, transport: str, peer_ip: str | None) -> None:
        task = asyncio.create_task(self.publish(data, transport, peer_ip))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)


class SyslogUDP(asyncio.DatagramProtocol):
    def __init__(self, collector: SyslogCollector):
        self.collector = collector

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.collector.schedule(data, "syslog_udp", addr[0] if addr else None)


async def _read_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, collector: SyslogCollector) -> None:
    peer = writer.get_extra_info("peername")
    peer_ip = peer[0] if peer else None
    while line := await reader.readline():
        await collector.publish(line.rstrip(b"\r\n"), "syslog_tcp", peer_ip)


async def _serve_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, collector: SyslogCollector) -> None:
    try:
        await _read_tcp(reader, writer, collector)
    except Exception:
        logger.exception("Syslog TCP client processing failed")
    finally:
        writer.close()
        await writer.wait_closed()


async def start_syslog(redis_client: Any, host: str, port: int, max_line_bytes: int = 1_048_576) -> tuple[asyncio.BaseTransport, asyncio.Server, SyslogCollector]:
    collector = SyslogCollector(redis_client, max_line_bytes)
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: SyslogUDP(collector), local_addr=(host, port))
    try:
        server = await asyncio.start_server(lambda reader, writer: asyncio.create_task(_serve_tcp(reader, writer, collector)), host, port, limit=max_line_bytes)
    except BaseException:
        transport.close()
        raise
    return transport, server, collector

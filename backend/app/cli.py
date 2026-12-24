from __future__ import annotations

import argparse
import asyncio
import json
import os
from sqlalchemy import select
import redis.asyncio as redis

from app.alerts.store import AgentRow, SessionLocal, create_agent_record, create_api_key_record, engine, init_db, list_api_keys, prune_events, remove_agent_record, revoke_api_keys, rotate_api_key
from app.api.agents import derive_status
from app.enrichment.ioc_feeds import add_ioc, list_iocs, sync_feed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    create_key = commands.add_parser("create-key", help="Create an API key; its raw value is printed once")
    create_key.add_argument("--agent-id", required=True)
    create_key.add_argument("--source-name", required=True)
    create_key.add_argument("--admin", action="store_true", help="Grant admin access to rule reload")
    list_keys = commands.add_parser("list-keys", help="List API key metadata (secrets are never displayed)")
    list_keys.add_argument("--agent-id")
    revoke = commands.add_parser("revoke-key", help="Revoke active API key(s) for an agent")
    revoke.add_argument("--agent-id", required=True)
    revoke.add_argument("--key-id", help="Revoke one key by its public metadata ID")
    rotate = commands.add_parser("rotate-key", help="Rotate an agent API key; new raw key is shown once")
    rotate.add_argument("--agent-id", required=True)
    list_agents = commands.add_parser("list-agents", help="List registered agents and derived status")
    create_agent = commands.add_parser("create-agent", help="Create an agent identity without issuing a key")
    enroll_agent = commands.add_parser("enroll-agent", help="Create an agent identity and issue its first key")
    for command in (create_agent, enroll_agent):
        command.add_argument("--agent-id", required=True)
        command.add_argument("--name", required=True)
        command.add_argument("--os")
        command.add_argument("--group", action="append", default=[], help="Agent group; repeat the option for multiple groups")
    remove_agent = commands.add_parser("remove-agent", help="Deactivate an agent and revoke its keys")
    remove_agent.add_argument("--agent-id", required=True)
    add_ioc_cmd = commands.add_parser("add-ioc", help="Add a malicious IP indicator to Redis")
    add_ioc_cmd.add_argument("--ip", required=True)
    add_ioc_cmd.add_argument("--feed", required=True)
    add_ioc_cmd.add_argument("--threat-type", required=True)
    add_ioc_cmd.add_argument("--malware-family")
    add_ioc_cmd.add_argument("--confidence", type=int)
    add_ioc_cmd.add_argument("--tag", action="append", default=[])
    commands.add_parser("list-iocs", help="List loaded malicious IP indicators")
    sync_iocs = commands.add_parser("sync-iocs", help="Import custom or Abuse.ch IOC feeds")
    sync_iocs.add_argument("--source", choices=("custom", "feodo", "threatfox"), default="custom")
    sync_iocs.add_argument("--path", help="Local custom JSON/CSV path; defaults to CUSTOM_IOC_FEED_PATH")
    prune = commands.add_parser("prune-events", help="Delete normalized events older than the retention window")
    prune.add_argument("--days", type=_positive_days, default=30, help="Retention period in days (default: 30)")
    return parser


def _positive_days(value: str) -> int:
    try:
        days = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("days must be a positive integer") from exc
    if days < 1:
        raise argparse.ArgumentTypeError("days must be a positive integer")
    return days


async def _run(args: argparse.Namespace) -> None:
    if args.command == "prune-events":
        await init_db()
        count = await prune_events(args.days)
        print(f"Pruned {count} normalized event(s) older than {args.days} day(s); alert records were retained.")
    elif args.command == "create-key":
        await init_db()
        key = await create_api_key_record(args.agent_id, args.source_name, args.admin, principal_type="collector")
        print(f"API key (shown once): {key}")
        print(f"agent_id={args.agent_id} source_name={args.source_name} admin={str(args.admin).lower()}")
    elif args.command == "list-keys":
        await init_db()
        rows = await list_api_keys(args.agent_id)
        headers = ("ID", "AGENT_ID", "SOURCE_NAME", "ACTIVE", "ADMIN", "CREATED_AT")
        values = [(r.key_id, r.agent_id, r.source_name, str(r.is_active).lower(), str(r.is_admin).lower(), r.created_at.isoformat()) for r in rows]
        widths = [max(len(headers[i]), *(len(row[i]) for row in values)) if values else len(headers[i]) for i in range(len(headers))]
        print(" | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))))
        print("-+-".join("-" * width for width in widths))
        for row in values:
            print(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))))
    elif args.command == "revoke-key":
        await init_db()
        count = await revoke_api_keys(args.agent_id, args.key_id)
        print(f"Revoked {count} API key(s) for agent_id={args.agent_id}")
    elif args.command == "rotate-key":
        await init_db()
        try:
            key = await rotate_api_key(args.agent_id)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        print(f"API key (shown once): {key}")
        print(f"agent_id={args.agent_id}")
    elif args.command == "list-agents":
        await init_db()
        async with SessionLocal() as session:
            agents = list((await session.scalars(select(AgentRow).order_by(AgentRow.name, AgentRow.agent_id))).all())
        headers = ("AGENT_ID", "NAME", "STATUS", "OS", "GROUPS", "LAST_SEEN")
        values = [(a.agent_id, a.name, derive_status(a), a.os or "—", ", ".join(json.loads(a.groups or "[]")), a.last_seen.isoformat() if a.last_seen else "—") for a in agents]
        widths = [max(len(headers[i]), *(len(row[i]) for row in values)) if values else len(headers[i]) for i in range(len(headers))]
        print(" | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))))
        print("-+-".join("-" * width for width in widths))
        for row in values:
            print(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))))
    elif args.command in {"create-agent", "enroll-agent"}:
        await init_db()
        try:
            agent, key = await create_agent_record(agent_id=args.agent_id, name=args.name, os_name=args.os, groups=args.group, enrollment_method="cli", issue_key=args.command == "enroll-agent")
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        print(f"Created agent_id={agent.agent_id} name={agent.name}")
        if key:
            print(f"API key (shown once): {key}")
    elif args.command == "remove-agent":
        await init_db()
        agent = await remove_agent_record(args.agent_id)
        if agent is None:
            raise SystemExit(f"Agent {args.agent_id!r} was not found")
        print(f"Removed agent_id={args.agent_id}; keys revoked; historical events retained")
    elif args.command in {"add-ioc", "list-iocs", "sync-iocs"}:
        client = redis.from_url(os.getenv("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True)
        try:
            if args.command == "add-ioc":
                item = await add_ioc(client, args.ip, feed=args.feed, threat_type=args.threat_type,
                                     malware_family=args.malware_family, confidence=args.confidence, tags=args.tag)
                print(json.dumps(item, indent=2))
            elif args.command == "list-iocs":
                print(json.dumps((await list_iocs(client, limit=1000))["items"], indent=2))
            else:
                count = await sync_feed(client, args.source, args.path)
                print(f"Imported {count} IOC(s) from {args.source}")
        except (ValueError, OSError) as exc:
            raise SystemExit(str(exc)) from exc
        finally:
            await client.aclose()
    await engine.dispose()


def main() -> None:
    asyncio.run(_run(build_parser().parse_args()))


if __name__ == "__main__":
    main()

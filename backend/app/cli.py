from __future__ import annotations

import argparse
import asyncio

from app.alerts.store import create_api_key_record, engine, init_db


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    create_key = commands.add_parser("create-key", help="Create an API key; its raw value is printed once")
    create_key.add_argument("--agent-id", required=True)
    create_key.add_argument("--source-name", required=True)
    create_key.add_argument("--admin", action="store_true", help="Grant admin access to rule reload")
    return parser


async def _run(args: argparse.Namespace) -> None:
    if args.command == "create-key":
        await init_db()
        key = await create_api_key_record(args.agent_id, args.source_name, args.admin)
        print(f"API key (shown once): {key}")
        print(f"agent_id={args.agent_id} source_name={args.source_name} admin={str(args.admin).lower()}")
    await engine.dispose()


def main() -> None:
    asyncio.run(_run(build_parser().parse_args()))


if __name__ == "__main__":
    main()

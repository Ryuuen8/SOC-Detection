"""Create or upgrade the local SIEM schema using SQLAlchemy metadata."""

import asyncio

from app.alerts.store import init_db


async def main() -> None:
    await init_db()


if __name__ == "__main__":
    asyncio.run(main())

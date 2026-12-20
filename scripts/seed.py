"""Builds the demo again: `uv run python scripts/seed.py`, with the DATABASE_URL of the server."""

import asyncio
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.config import Settings
from app.main import create_app
from app.seed.runner import reset_demo


async def main() -> None:
    app = create_app(Settings(run_jobs=False, seed_on_empty=False, rate_limit_enabled=False))
    async with app.router.lifespan_context(app):
        started = time.perf_counter()
        await reset_demo(app.state.services)
        print(f"Demo ready after {time.perf_counter() - started:.1f} s")


if __name__ == "__main__":
    asyncio.run(main())

"""python -m safegate_control.icap — ICAP-сервер SafeGate."""

import asyncio
import logging
import os
from pathlib import Path

from .server import build_from_env, serve

BASE = Path(__file__).resolve().parents[2]

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
asyncio.run(serve(build_from_env(BASE), os.environ.get("SAFEGATE_ICAP_HOST", "0.0.0.0"),
                  int(os.environ.get("SAFEGATE_ICAP_PORT", "1344"))))

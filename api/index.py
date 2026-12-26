"""Vercel Serverless Python ASGI entrypoint for Sentinel."""

from __future__ import annotations

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

os.environ.setdefault("SENTINEL_CORS_ORIGINS", "*")

from sentinel.app.api import app  # noqa: E402, F401

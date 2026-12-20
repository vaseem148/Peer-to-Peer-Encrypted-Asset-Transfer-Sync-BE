"""The long-lived objects that requests and background work share."""

from dataclasses import dataclass, field

from fastapi import FastAPI

from app.core.config import Settings
from app.core.db import Database
from app.core.realtime import RealtimeHub
from app.modules.rooms.service import Rooms
from app.seed.status import SeedStatus


@dataclass
class Services:
    app: FastAPI
    settings: Settings
    db: Database
    hub: RealtimeHub
    rooms: Rooms
    seed: SeedStatus = field(default_factory=SeedStatus)

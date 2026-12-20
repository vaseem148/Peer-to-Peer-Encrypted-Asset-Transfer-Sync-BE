"""What a visitor can see without an account."""

from fastapi import APIRouter
from sqlalchemy import select

from app.core.schemas import ERROR_RESPONSES, ApiModel, Text
from app.deps import ServicesDep, SessionDep
from app.modules.auth.models import User
from app.seed.people import PEOPLE

router = APIRouter(prefix="/public", tags=["public"], responses=ERROR_RESPONSES)


class DemoAccount(ApiModel):
    email: str
    password: str
    name: str
    role: Text
    phrase: str
    """The recovery phrase. It is public for these accounts only, so that the browser of a visitor
    can become a device of theirs without another device that says yes."""


class DemoOut(ApiModel):
    ready: bool
    step: str
    percent: int
    reset_hours: float
    accounts: list[DemoAccount]


@router.get("/demo", response_model=DemoOut)
async def demo(session: SessionDep, services: ServicesDep) -> DemoOut:
    known = set(await session.scalars(select(User.email).where(User.is_demo)))
    return DemoOut(
        ready=services.seed.state != "running" and all(p.email in known for p in PEOPLE),
        step=services.seed.step,
        percent=services.seed.percent,
        reset_hours=services.settings.demo_reset_hours,
        accounts=[
            DemoAccount(
                email=p.email,
                password=p.password,
                name=p.name,
                role=Text(en=p.role_en, ar=p.role_ar),
                phrase=p.phrase,
            )
            for p in PEOPLE
        ],
    )

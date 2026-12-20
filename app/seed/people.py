"""The people of the demo. All made up, like their company and its tower."""

import random
from dataclasses import dataclass

from qanat.codes import WORDS, WORDS_IN_PHRASE


@dataclass(frozen=True)
class DemoPerson:
    email: str
    name: str
    role_en: str
    role_ar: str
    password: str = "Demo@123"

    @property
    def phrase(self) -> str:
        """Always the same words, because the website shows them. Real phrases are random."""
        pick = random.Random(f"qanat demo {self.email}")
        return " ".join(pick.choice(WORDS) for _ in range(WORDS_IN_PHRASE))


LAYLA = DemoPerson(
    "layla@qanat.demo",
    "Layla Haddad",
    "Project lead, owns the folder",
    "مديرة المشروع، مالكة المجلد",
)
OMAR = DemoPerson(
    "omar@qanat.demo", "Omar Nasser", "Site engineer, edits files", "مهندس الموقع، يعدّل الملفات"
)
NOOR = DemoPerson(
    "noor@qanat.demo", "Noor Rahman", "Cost planner, edits files", "مخطِّطة التكاليف، تعدّل الملفات"
)

PEOPLE = (LAYLA, OMAR, NOOR)

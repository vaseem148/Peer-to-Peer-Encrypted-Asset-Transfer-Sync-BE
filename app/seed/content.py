"""Files of the demo folder. The tower, the prices and the people do not exist."""

import random

NOTES = [
    """# Harbour Tower, site meeting

- Formwork for level 12 starts on Sunday
- Omar scans the slab before the pour
- Facade samples arrive next week
""",
    """# Harbour Tower, site meeting

- Formwork for level 12 is closed
- The scan shows 14 mm at the north corner, Omar checks it again
- Facade samples are in the site office
- Noor compares the two facade offers

## Open
- [ ] Crane time for the glass
- [ ] Lift shaft tolerance
""",
    """# Harbour Tower, site meeting

- Second scan of level 12 is fine, the first one had a wrong reference point
- Pour on Tuesday, 05:30, 180 m3
- Facade: offer B, if the crane time is included

## Open
- [x] Lift shaft tolerance
- [ ] Crane time for the glass
- [ ] Two versions of the budget. Omar and Noor, please look at it together
""",
]

NOTES_AR = """# برج الميناء، اجتماع الموقع

- أُغلقت قوالب الطابق الثاني عشر
- يعيد عمر مسح البلاطة عند الزاوية الشمالية
- وصلت عيّنات الواجهة إلى مكتب الموقع
"""

OFFER = """# Facade, offer B

| Item | Amount |
| --- | ---: |
| Unitised panels, 4,180 m2 | 1,960,000 |
| Glass, double, coated | 290,000 |
| Installation | 410,000 |

Valid for 60 days. Crane time is not included.
"""

CRANE = "Crane 1: levels 1 to 20\nCrane 2: facade only\n"

BOOKS = """# Books

- Water under the desert: how qanats were dug
- Thinking in systems
- The design of everyday things
"""


def budget(*, facade: int = 2_250_000, crane: int = 380_000) -> str:
    rows = [
        ("Item", "Planned", "Spent"),
        ("Foundation", 3_100_000, 3_084_500),
        ("Concrete frame", 6_400_000, 3_912_000),
        ("Facade", facade, 0),
        ("Cranes", crane, 171_000),
        ("Lifts", 1_250_000, 250_000),
        ("Site office", 96_000, 41_300),
    ]
    return "\n".join(",".join(str(cell) for cell in row) for row in rows) + "\n"


def scan(*, corrected: bool = False) -> bytes:
    """A laser scan of a slab: about a megabyte of points. The correction moves one corner, which is
    one chunk out of many."""
    pick = random.Random(12)
    lines = ["x,y,z"]
    for row in range(180):
        for column in range(240):
            height = 48.000 + pick.gauss(0, 0.002)
            if row < 6 and column < 60 and not corrected:
                height += 0.014
            lines.append(f"{column * 0.2:.3f},{row * 0.2:.3f},{height:.4f}")
    return ("\n".join(lines) + "\n").encode()


SITE_PLAN = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 420" font-family="sans-serif">
  <rect width="640" height="420" fill="#eef3f2"/>
  <path d="M0 330 C120 310 220 352 340 336 S560 300 640 322 V420 H0Z" fill="#b9dbe4"/>
  <text x="40" y="392" font-size="15" fill="#2d6273">Harbour basin</text>
  <g fill="none" stroke="#9aa9a8" stroke-width="10"><path d="M0 60H640"/><path d="M520 60V312"/></g>
  <text x="20" y="46" font-size="13" fill="#52646a">Quay road</text>
  <rect x="180" y="110" width="200" height="170" fill="#fff" stroke="#10242b" stroke-width="3"/>
  <rect x="245" y="160" width="70" height="70" fill="#10242b"/>
  <text x="280" y="200" font-size="12" fill="#fff" text-anchor="middle">Core</text>
  <text x="280" y="135" font-size="14" fill="#10242b" text-anchor="middle">Tower, 38 levels</text>
  <g stroke="#9a5b2c" stroke-width="2" fill="none">
    <circle cx="140" cy="195" r="84" stroke-dasharray="6 6"/>
    <circle cx="430" cy="195" r="84" stroke-dasharray="6 6"/>
  </g>
  <g fill="#9a5b2c"><circle cx="140" cy="195" r="7"/><circle cx="430" cy="195" r="7"/></g>
  <g font-size="12" fill="#9a5b2c">
    <text x="112" y="180">Crane 1</text><text x="406" y="180">Crane 2</text>
  </g>
  <rect x="546" y="96" width="76" height="48" fill="#d3dad9" stroke="#10242b"/>
  <text x="584" y="124" font-size="11" fill="#10242b" text-anchor="middle">Site office</text>
  <rect x="546" y="160" width="76" height="92" fill="#e0a06a" stroke="#10242b"/>
  <text x="584" y="210" font-size="11" fill="#10242b" text-anchor="middle">Storage</text>
</svg>
"""

"""People and devices for the tests. They use the same client as the terminal tool."""

from dataclasses import dataclass, field
from itertools import count

import httpx

from qanat.client import Account
from qanat.codes import new_phrase
from qanat.keys import DeviceKeys

PASSWORD = "Passw0rd!"
_numbers = count(1)


@dataclass(eq=False)
class Person:
    """An account with a first device, which is in already."""

    account: Account
    email: str
    phrase: str = field(default_factory=new_phrase)

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.account.api.token}"}

    async def second_device(self, name: str = "Tablet", *, let_in: bool = True) -> Account:
        other = await Account.sign_in(self.account.api.http, self.email, PASSWORD)
        assert await other.enter(name) is False
        if let_in:
            await self.account.approve(other.keys.id)
        return other


async def make_person(http: httpx.AsyncClient, name: str = "Layla Haddad") -> Person:
    email = f"person{next(_numbers)}@example.com"
    data = {"email": email, "password": PASSWORD, "name": name}
    answer = await http.post("/api/auth/register", json=data)
    assert answer.status_code == 201, answer.text
    account = await Account.sign_in(http, email, PASSWORD, DeviceKeys.generate())
    assert await account.enter("Laptop")
    return Person(account, email)

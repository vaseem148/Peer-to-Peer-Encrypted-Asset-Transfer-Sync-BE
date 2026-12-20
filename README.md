# Qanat API

**Files go straight from one device to another, and shared folders stay in step, through a server that cannot read any of
it.** A qanat (قناة) is an underground channel that brings water through the desert without losing it to the sun. This one
does the same with files.

This repository holds two things:

- `app/`: the server (Python, FastAPI, PostgreSQL). It introduces devices to each other, passes on sealed bytes when there
  is no direct way, and keeps sealed folders.
- `qanat/`: the protocol and a client for the terminal. The server does not need to be trusted, because everything that
  matters is checked here.

Web app (Next.js, English and Arabic), with its own implementation of the same protocol:
**[Peer-to-Peer-Encrypted-Asset-Transfer-Sync-FE](https://github.com/vaseem148/Peer-to-Peer-Encrypted-Asset-Transfer-Sync-FE)**

> Nobody has audited this code. It follows published standards and is tested against their values, but it is a portfolio
> project: do not let a life or a company depend on it.

## Contents

[What it does](#what-it-does) · [What the server knows](#what-the-server-knows) · [Architecture](#architecture) ·
[Quick start](#quick-start) · [From the terminal](#from-the-terminal) · [How it works](#how-it-works) ·
[Attacks](#attacks-and-what-stops-them) · [Tests](#tests) · [Deploy](#deploy) · [Limits](#limits)

## What it does

- **Send files with a code.** `7861-atlas-rabbit-palace`: the number finds the room, the three words are the secret. No
  account, no upload. Browser to browser over WebRTC, or with a terminal on either side.
- **Survive a bad line.** A transfer that breaks goes on where it stopped, and changes from the direct way to the relay
  if it has to.
- **Move only what is new.** Files are cut where their content says so. In the demo on the landing page, a changed picture
  of 1.6 MB costs 173 KB: 18 of its 21 chunks were there already.
- **Share folders.** People change files at the same time and without a network. If two of them change the same file,
  both versions stay until somebody decides.
- **Let in devices, not passwords.** A new browser can read nothing until a device that is already in has signed for it. The
  password alone opens no file.
- **Show its work.** Every device key stands in a public log that can only grow. Browsers check that with every visit.

## What the server knows

| It knows | It cannot know |
| --- | --- |
| Accounts, and the devices of each with the names they were given | Private keys and the twelve words of the recovery phrase |
| Who shares a folder with whom, and when something changes | The name of the folder, the names of the files, what is in them |
| How large the sealed chunks are | That the same file also lies in another folder |
| That two devices met in room 7861, from which addresses, and how many bytes went through the relay | The three words, and anything that was said or sent |

The web app has a page for every folder that shows both columns of this table with real data.

## Architecture

```mermaid
flowchart LR
  A["Device A<br/>browser or terminal"]
  B["Device B<br/>browser or terminal"]
  subgraph server [Server]
    ROOMS["Rooms<br/>signalling and relay, in memory"]
    MAIL["Folders<br/>sealed operations and chunks"]
    DEV["Devices<br/>public keys and signatures"]
    LOG["Key log<br/>Merkle tree, signed heads"]
    HUB["WebSocket hub"]
    PG[("PostgreSQL")]
  end
  A <== "WebRTC, sealed" ==> B
  A -- "sealed notes and frames" --> ROOMS --> B
  A -- "seal and sign" --> MAIL
  MAIL -- "check and open" --> B
  A --> DEV --> LOG
  MAIL --> PG
  DEV --> PG
  LOG --> PG
  PG -- "NOTIFY" --> HUB -- "something changed" --> B
```

| Concern | Choice |
| --- | --- |
| API | FastAPI, Pydantic v2, Python 3.12, [uv](https://docs.astral.sh/uv/) |
| Database | PostgreSQL 16, SQLAlchemy 2 (async) with asyncpg, Alembic; embedded through `pgserver` in development |
| Realtime | WebSocket, fanned out with `LISTEN/NOTIFY`; an event of a rolled back transaction is never sent |
| Jobs | A queue in Postgres (`FOR UPDATE SKIP LOCKED`, leases, retries); no Redis |
| Cryptography | [`cryptography`](https://cryptography.io) for AES-GCM, ECDH, ECDSA and HKDF; SPAKE2, HPKE, Merkle proofs and FastCDC are written here |
| Auth | Argon2id, 15 minute access tokens, rotating refresh cookie, single-use WebSocket tickets |
| Operations | structlog with request ids, Prometheus at `/metrics`, `/api/health` |
| Quality | pytest, Hypothesis, mypy strict, ruff |

```
qanat/         the protocol: spake2, hpke, sealed, chunks, merkle, keys, vaults, oplog, files
               and what uses it: transfer, client, sync, cli
app/
  modules/     HTTP and sockets: rooms, vaults, devices, keylog, realtime, auth, public
  seed/        the demo: three people who share a folder, filled through the same client as everybody
  core/        settings, database, jobs, realtime, security, errors
scripts/       seed.py, vectors.py (values that the TypeScript side has to agree with)
tests/
```

## Quick start

Needs [uv](https://docs.astral.sh/uv/) and nothing else. PostgreSQL comes as a Python package.

```bash
uv sync
uv run python -m app
```

Docs: http://localhost:4010/api/docs. The demo is filled at the first start. Logins: `layla@qanat.demo`, `omar@qanat.demo`,
`noor@qanat.demo`, password `Demo@123`. `.env.example` explains every setting.

```bash
uv run pytest
uv run ruff check . && uv run mypy app qanat tests scripts
uv run python scripts/seed.py                                           # a fresh demo
uv run python scripts/vectors.py ../qanat-web/src/lib/qanat/vectors.json   # after a change of the protocol
```

## From the terminal

```bash
uv run python -m qanat send plan.pdf photos.zip        # prints a code like 4271-falcon-dune-amber
uv run python -m qanat receive 4271-falcon-dune-amber ./inbox
uv run python -m qanat receive --delta 4271-…  ./inbox # reuses chunks of files that are there already

uv run python -m qanat sync ./shared --email layla@qanat.demo --vault "Harbour Tower"
```

The other side can be a browser. `sync` keeps a folder on the disk and a shared folder the same in both directions. The
first time, the terminal has to be let in from another device (or with `--phrase`). `--server` or `QANAT_SERVER` sets the
address of the API.

## How it works

**1. Two devices find a key** ([`spake2.py`](qanat/spake2.py), RFC 9382). Both know three words of 256, which is only 24 bits. With
an ordinary handshake, whoever records it could try all 16.7 million combinations at home. SPAKE2 gives nothing to try
against: each guess needs a live answer, and the sender leaves after three wrong ones. That is a chance of 1 in 5.6 million.

**2. They talk through a sealed channel** ([`sealed.py`](qanat/sealed.py)). AES-256-GCM with a counter that is never sent: both sides
count, so a repeated, dropped or moved message does not open. Signalling goes through the same seal, so the server cannot
put itself into the WebRTC connection. Each direction and each way (signalling, direct, relay) has its own key.

**3. Files are cut by content** ([`chunks.py`](qanat/chunks.py), FastCDC). A cut is made where a hash over the last 32 bytes has
enough zeros. After an insertion at the front, the following cuts fall into the same places again, so only the chunk
around the change is new. The hash is computed for all positions at once with NumPy. The receiver says which chunks it
has, checks each one, and compares the Merkle root of the file at the end.

**4. A device is let in by a device** ([`keys.py`](qanat/keys.py)). A device is two key pairs, and its id is their hash. Every device
was signed by an earlier one, back to the first: the recovery phrase of twelve words. Others follow this chain of
signatures and ignore whatever does not lead back. Two people can compare thirty digits on the phone to be sure that
nobody stands between them.

**5. A folder is a log** ([`oplog.py`](qanat/oplog.py), [`vaults.py`](qanat/vaults.py)). Every change is sealed, signed, and linked to the last
one of the same device. It also says how long the log was for its author, and its fingerprint. If the server shows two people
two different histories, the next change that passes between them gives it away. The key of a folder is sealed for every
device with HPKE (RFC 9180) and signed by the one who sealed it. When somebody is removed, a new key begins.

**6. Changes meet** ([`files.py`](qanat/files.py)). Every version carries a clock: how many changes of each device its author had
seen. A version replaces those that it has seen. Two that have not seen each other are both kept. The result does not
depend on the order of arrival, and a property test checks that with random devices, orders and gaps.

**7. Keys stand in public** ([`merkle.py`](qanat/merkle.py), RFC 9162, the tree of Certificate Transparency). If the server gave somebody a wrong
key for a device, that key would have to stand in the log, where its owner sees it, or the log would have to be rewritten.
A browser remembers the last signed head and asks for a proof that the new one contains it.

## Attacks and what stops them

The web app has a page where you play the attacker against the real code.

| Attack | What stops it |
| --- | --- |
| Sit between two devices | SPAKE2: without the words both sides compute other keys, and the confirmation fails |
| Guess the words | Three tries, then the room closes |
| Change, repeat or drop a message | AES-GCM under a counter that both sides keep |
| Add a device to somebody's account | It has no signature that leads back to the first device |
| Hand out a folder key that the server knows | Keys are signed, and only taken from devices of members |
| Leave a change out of the history | Each device links its changes |
| Show two people two histories | Each change names the fingerprint of the log that its author saw |
| Rewrite the key log | No proof leads from the remembered head to the new one |
| Use a stolen refresh token | It works once; the second use ends the session |

## Tests

`uv run pytest` starts its own PostgreSQL. 113 tests, 94% of the lines, among them:

- the published values of SPAKE2, HPKE and Certificate Transparency
- every inclusion and consistency proof of every small log, right ones and wrong ones
- a transfer whose line breaks in the middle, and during the handshake
- a server that changes a frame, a chunk, a key, a signature or an entry of the log: each is found
- random devices that change a folder in random order end up with the same folder
- parallel writers, parallel uploads at the edge of the quota, a worker that dies half-way

The TypeScript implementation is checked against values that this one writes (`scripts/vectors.py`), so a difference
between the two is found before two devices cannot talk to each other.

## Deploy

- **Database:** [Neon](https://neon.tech) (free tier). Use the direct connection string; `LISTEN/NOTIFY` does not work through
  a pooler.
- **API:** `render.yaml` is a Render blueprint. Set `DATABASE_URL` and `WEB_ORIGIN`. `LOG_SECRET` signs the key log and must
  never change.
- **Anywhere else:** the `Dockerfile` runs as a normal user and has a health check.
- **TURN:** optional. Without a TURN server, devices behind strict firewalls use the relay of this server.

## Limits

- **A web page is as honest as whoever serves it.** A bad host could deliver other JavaScript that gives the keys away. The
  client for the terminal does not have this problem.
- **The server sees who, when and how much**, as the table above says. It does not try to hide that.
- **The curve arithmetic for SPAKE2 is plain Python** ([`p256.py`](qanat/p256.py)), because `cryptography` does not offer it. It is right,
  but its running time depends on the numbers. Everything else runs on OpenSSL.
- **Who was removed keeps what they had.** New changes have a new key; old chunks are not sealed again.
- **Rooms live in the memory of one process.** Several instances need a load balancer that sends a room number to one of them.
- **Chunks are stored in PostgreSQL**, 100 MB per folder. Large folders should move them to object storage; the server only
  handles names and sealed bytes, so nothing else changes.
- **The relay stops after 200 MB per room.** What goes directly has no limit.
- The free tier sleeps after 15 minutes; the first request then takes up to a minute.

## License

[MIT](LICENSE)

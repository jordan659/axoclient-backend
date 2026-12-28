"""AxoClient API. Run: ADMIN_UUID=<your uuid> uvicorn main:app --host 0.0.0.0 --port 8000"""
import hashlib, os, secrets, sqlite3, time, uuid
import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

ADMIN_UUID = os.getenv("ADMIN_UUID", "").replace("-", "").lower()
BADGES = {"default", "axoplus", "mod", "eigenaar", "none"}
db = sqlite3.connect(os.getenv("DB", "axo.db"), check_same_thread=False, isolation_level=None)
db.row_factory = sqlite3.Row
db.executescript("""
CREATE TABLE IF NOT EXISTS users(uuid TEXT PRIMARY KEY, name TEXT, badge TEXT DEFAULT 'default', cape TEXT DEFAULT '', server TEXT DEFAULT '', seen REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, uuid TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS friends(a TEXT, b TEXT, accepted INTEGER DEFAULT 0, PRIMARY KEY(a,b));
CREATE TABLE IF NOT EXISTS capes(id TEXT PRIMARY KEY, name TEXT, url TEXT);
""")
app = FastAPI()
challenges: dict[str, float] = {}

class Verify(BaseModel):
    name: str = Field(pattern=r"^\w{1,16}$")
    serverId: str
class Sync(BaseModel):
    server: str = Field(max_length=100)
    players: list[str] = Field(max_length=500)
class Name(BaseModel):
    name: str = Field(pattern=r"^\w{1,16}$")
class Cape(BaseModel):
    cape: str
class Badge(Name):
    badge: str
class NewCape(BaseModel):
    name: str = Field(min_length=1, max_length=32)
    url: str = Field(max_length=512, pattern=r"^https://")

def digest(t): return hashlib.sha256(t.encode()).hexdigest()

async def has_joined(name, server_id):
    async with httpx.AsyncClient(timeout=8) as c:
        r = await c.get("https://sessionserver.mojang.com/session/minecraft/hasJoined", params={"username": name, "serverId": server_id})
    return r.json() if r.status_code == 200 else None

def user(authorization: str = Header("")):
    row = db.execute("SELECT u.* FROM tokens t JOIN users u USING(uuid) WHERE t.hash=? AND t.expires>?",
                     (digest(authorization.removeprefix("Bearer ")), time.time())).fetchone()
    if not row: raise HTTPException(401, "niet ingelogd")
    return row

def is_admin(u): return bool(ADMIN_UUID) and u["uuid"].replace("-", "") == ADMIN_UUID
def admin(u=Depends(user)):
    if not is_admin(u): raise HTTPException(403, "geen admin")
    return u

def find(name):
    row = db.execute("SELECT * FROM users WHERE name=? COLLATE NOCASE ORDER BY seen DESC", (name,)).fetchone()
    if not row: raise HTTPException(404, "speler gebruikt AxoClient nog niet")
    return row

@app.post("/auth/challenge")
def challenge():
    now = time.time()
    for k in [k for k, v in challenges.items() if v < now]: del challenges[k]
    if len(challenges) > 10000: raise HTTPException(429)
    sid = secrets.token_hex(20)
    challenges[sid] = now + 30
    return {"serverId": sid}

@app.post("/auth/verify")
async def verify(v: Verify):
    if challenges.pop(v.serverId, 0) < time.time(): raise HTTPException(401, "challenge verlopen")
    p = await has_joined(v.name, v.serverId)
    if not p: raise HTTPException(401, "Mojang kent deze login niet")
    uid = str(uuid.UUID(p["id"]))
    db.execute("INSERT INTO users(uuid,name) VALUES(?,?) ON CONFLICT(uuid) DO UPDATE SET name=excluded.name", (uid, p["name"]))
    token = secrets.token_urlsafe(32)
    db.execute("DELETE FROM tokens WHERE expires<?", (time.time(),))
    db.execute("INSERT INTO tokens VALUES(?,?,?)", (digest(token), uid, time.time() + 86400))
    return {"token": token}

@app.post("/sync")
def sync(s: Sync, u=Depends(user)):
    me, now = u["uuid"], time.time()
    db.execute("UPDATE users SET server=?, seen=? WHERE uuid=?", (s.server, now, me))
    players = {}
    for pid in s.players:
        r = db.execute("SELECT badge,cape FROM users WHERE uuid=? AND seen>?", (pid, now - 40)).fetchone()
        players[pid] = {"badge": r["badge"] if r else None, "cape": r["cape"] if r else None}
    friends = []
    for f in db.execute("SELECT * FROM friends WHERE a=? OR b=?", (me, me)):
        o = db.execute("SELECT * FROM users WHERE uuid=?", (f["b"] if f["a"] == me else f["a"],)).fetchone()
        online = bool(f["accepted"]) and o["seen"] > now - 40
        friends.append({"name": o["name"], "online": online, "server": o["server"] if online else "",
                        "pending": not f["accepted"], "incoming": f["b"] == me})
    capes = [dict(c) for c in db.execute("SELECT * FROM capes")]
    return {"players": players, "friends": friends, "capes": capes, "admin": is_admin(u)}

PAIR = "((a=? AND b=?) OR (a=? AND b=?))"
def pair(x, y): return (x, y, y, x)

@app.post("/friends/{action}")
def friend(action: str, n: Name, u=Depends(user)):
    me, other = u["uuid"], find(n.name)["uuid"]
    if me == other: raise HTTPException(400)
    if action == "request":
        if not db.execute(f"SELECT 1 FROM friends WHERE {PAIR}", pair(me, other)).fetchone():
            db.execute("INSERT INTO friends(a,b) VALUES(?,?)", (me, other))
    elif action == "accept": db.execute("UPDATE friends SET accepted=1 WHERE a=? AND b=?", (other, me))
    elif action == "remove": db.execute(f"DELETE FROM friends WHERE {PAIR}", pair(me, other))
    else: raise HTTPException(404)
    return {"ok": True}

@app.post("/cape")
def wear(c: Cape, u=Depends(user)):
    if c.cape and not db.execute("SELECT 1 FROM capes WHERE id=?", (c.cape,)).fetchone(): raise HTTPException(404)
    db.execute("UPDATE users SET cape=? WHERE uuid=?", (c.cape, u["uuid"]))
    return {"ok": True}

@app.post("/admin/badge")
def badge(b: Badge, u=Depends(admin)):
    if b.badge not in BADGES: raise HTTPException(400)
    db.execute("UPDATE users SET badge=? WHERE uuid=?", (b.badge, find(b.name)["uuid"]))
    return {"ok": True}

@app.post("/admin/cape")
def add_cape(c: NewCape, u=Depends(admin)):
    db.execute("INSERT INTO capes VALUES(?,?,?)", (secrets.token_hex(6), c.name, c.url))
    return {"ok": True}

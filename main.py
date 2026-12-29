import hashlib, hmac, os, sqlite3, time
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse

app = FastAPI()
db = sqlite3.connect("chat.db", check_same_thread=False)
db.execute("CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt BLOB, pw BLOB)")
db.execute("CREATE TABLE IF NOT EXISTS msgs(sender TEXT, target TEXT, text TEXT, at REAL)")
online = {}  # name -> set of sockets

PAGE = """<!doctype html><html lang="fa" dir="rtl"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>پیام‌رسان</title>
<style>body{font-family:Tahoma;max-width:500px;margin:auto;padding:10px}input,button{font:inherit;padding:10px;margin:3px 0;width:100%;box-sizing:border-box}
#log{height:55vh;overflow:auto;border:1px solid #ccc;padding:8px}#log p{overflow-wrap:anywhere}[hidden]{display:none}</style>
<div id="login"><input id="u" placeholder="نام کاربری"><input id="p" type="password" placeholder="رمز (حداقل ۶ حرف)"><button onclick="start()">ورود / ثبت‌نام</button></div>
<div id="chat" hidden><input id="to" placeholder="نام کاربری طرف مقابل" oninput="draw()"><div id="log"></div><input id="t" placeholder="پیام…"><button onclick="send()">ارسال</button></div>
<script>
let ws, me, all = [];
const $ = id => document.getElementById(id);
function start() {
  me = $("u").value.trim().toLowerCase();
  ws = new WebSocket((location.protocol == "https:" ? "wss://" : "ws://") + location.host + "/ws");
  ws.onopen = () => ws.send(JSON.stringify({name: me, password: $("p").value}));
  ws.onmessage = e => {
    const d = JSON.parse(e.data);
    if (d.error) return alert(d.error);
    if (d.history) { all = d.history; $("login").hidden = true; $("chat").hidden = false; }
    else all.push(d);
    draw();
  };
  ws.onclose = () => { $("login").hidden = false; $("chat").hidden = true; };
}
function draw() {
  const other = $("to").value.trim().toLowerCase(), log = $("log");
  log.textContent = "";
  for (const m of all) {
    if (!((m.sender == me && m.target == other) || (m.sender == other && m.target == me))) continue;
    const p = document.createElement("p");
    p.textContent = m.sender + ": " + m.text;
    log.append(p);
  }
  log.scrollTop = log.scrollHeight;
}
function send() {
  const target = $("to").value.trim().toLowerCase(), text = $("t").value.trim();
  if (!target || !text) return;
  ws.send(JSON.stringify({target, text}));
  $("t").value = "";
}
</script></html>"""


@app.get("/", response_class=HTMLResponse)
def home():
    return PAGE


def login(name, password):
    if not (3 <= len(name) <= 20 and len(password) >= 6):
        return False
    row = db.execute("SELECT salt, pw FROM users WHERE name=?", (name,)).fetchone()
    salt = row[0] if row else os.urandom(16)
    pw = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    if row:
        return hmac.compare_digest(pw, row[1])
    with db:
        db.execute("INSERT INTO users VALUES(?,?,?)", (name, salt, pw))
    return True


@app.websocket("/ws")
async def chat(ws: WebSocket):
    await ws.accept()
    name = None
    try:
        first = await ws.receive_json()
        candidate = str(first.get("name", "")).strip().lower()
        if not login(candidate, str(first.get("password", ""))):
            await ws.send_json({"error": "نام یا رمز درست نیست (نام ۳ تا ۲۰ حرف، رمز حداقل ۶)"})
            await ws.close()
            return
        name = candidate
        online.setdefault(name, set()).add(ws)
        rows = db.execute("SELECT sender,target,text FROM msgs WHERE sender=? OR target=? ORDER BY at", (name, name))
        await ws.send_json({"history": [dict(zip(("sender", "target", "text"), r)) for r in rows]})
        while True:
            data = await ws.receive_json()
            target = str(data.get("target", "")).strip().lower()
            text = str(data.get("text", ""))[:2000]
            if not target or not text:
                continue
            with db:
                db.execute("INSERT INTO msgs VALUES(?,?,?,?)", (name, target, text, time.time()))
            message = {"sender": name, "target": target, "text": text}
            for sock in list(online.get(name, set()) | online.get(target, set())):
                try:
                    await sock.send_json(message)
                except Exception:
                    pass
    except WebSocketDisconnect:
        pass
    finally:
        if name:
            online.get(name, set()).discard(ws)

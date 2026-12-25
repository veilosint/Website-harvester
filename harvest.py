import asyncio
import bisect
import json
import os
import re
import secrets
import time
from urllib.parse import quote, unquote, urlparse

from bs4 import BeautifulSoup, Comment, Declaration, Doctype, ProcessingInstruction
from curl_cffi.requests import AsyncSession
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, StreamingResponse

app = FastAPI(title="Response Harvester")

# ---------------------------------------------------------------- settings (Render -> Environment)
TIMEOUT = float(os.getenv("TIMEOUT", "12"))            # seconds per request
CONCURRENCY = int(os.getenv("CONCURRENCY", "40"))      # sites worked on at the same time
DELAY = float(os.getenv("DELAY", "0.3"))               # pause between two tries on the SAME site
MAX_BODY = int(os.getenv("MAX_BODY", "300000"))        # characters of a response kept in memory
API_KEY = os.getenv("API_KEY", "")                     # optional: if set, the page asks for it
IMPERSONATE = "chrome"
ERROR_STOP = 3                                         # ...or this many failed requests (timeouts, dead hosts) in a row
SITE_BUDGET = float(os.getenv("SITE_BUDGET", "90"))    # max seconds on any one site
BLOCK_STOP = 3                                         # give up on a site after this many blocked tries in a row

app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST"], allow_headers=["*"])

DEFAULT_NAMES = ["bear", "admin", "test", "john", "alex", "mike", "david", "chris", "sam", "max",
                 "ryan", "jake", "kevin", "mark", "dave", "tom", "jack", "sara", "anna", "emma"]

CF_MARKERS = ("just a moment...", "cf-browser-verification", "attention required! | cloudflare",
              "enable javascript and cookies to continue", "_cf_chl_opt")


# ---------------------------------------------------------------- helpers
def build_url(template: str, name: str) -> str:
    return template.replace("{username}", quote(name, safe="")).replace("|", "%7C")


def detect_block(status: int, body_lower: str, headers: dict):
    is_cf = (headers.get("server", "").lower().startswith("cloudflare")
             or "cf-ray" in headers or "cf-mitigated" in headers)
    if headers.get("cf-mitigated") == "challenge" or any(m in body_lower for m in CF_MARKERS):
        return "cloudflare_challenge"
    if status in (403, 429, 503) and is_cf:
        return f"cloudflare_block_{status}"
    if status == 429:
        return "rate_limited_429"
    if status == 403:
        return "http_403_blocked"
    if status == 503:
        return "http_503"
    return None


def safe_target(url: str) -> bool:
    """Refuse obvious internal addresses (this tool fetches whatever URL it is given)."""
    host = (urlparse(url.replace("{username}", "x")).hostname or "").lower()
    if not host or host in ("localhost", "0.0.0.0") or host.endswith((".local", ".internal")):
        return False
    return not re.match(r"^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|::1|\[)", host)


async def fetch(session, url: str) -> dict:
    t = time.perf_counter()
    try:
        r = await session.get(url, timeout=TIMEOUT, allow_redirects=True,
                              headers={"Accept": "application/json, text/html;q=0.9, */*;q=0.8"})
        raw = r.content.decode("utf-8", errors="ignore")
        headers = {k.lower(): v for k, v in r.headers.items()}
        return {"ok": True, "status": r.status_code, "body": raw[:MAX_BODY], "truncated": len(raw) > MAX_BODY,
                "final_url": str(getattr(r, "url", url) or url), "headers": headers,
                "ms": int((time.perf_counter() - t) * 1000)}
    except Exception as e:
        msg = str(e)
        reason = "no_such_host" if "resolve host" in msg.lower() else f"{type(e).__name__}: {msg[:120]}"
        return {"ok": False, "error": reason, "ms": int((time.perf_counter() - t) * 1000)}


def page_text(raw: str) -> str:
    """Only the text a source viewer shows in plain text: text between tags and the contents of <script>/<style>.
    Tags, attribute values (og: meta, hrefs, classes) and comments are dropped."""
    soup = BeautifulSoup(raw, "html.parser")
    parts = []
    for node in soup.find_all(string=True):
        if isinstance(node, (Comment, Doctype, Declaration, ProcessingInstruction)):
            continue
        t = str(node).strip()
        if t:
            parts.append(t)
    return "\n".join(parts)


def extract_name_windows(raw: str, name: str, words: int = 100, max_chars: int = 3000) -> dict:
    """+-`words` words around every mention of the name in the page text; overlapping windows are merged.
    A side is also capped at `max_chars` characters so one huge minified JSON line cannot flood the file."""
    text = page_text(raw)
    spans = [(m.start(), m.end()) for m in re.finditer(r"\S+", text)]
    starts = [a for a, _ in spans]
    pat = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])", re.IGNORECASE)
    mentions = [m for m in pat.finditer(text)]
    out = {"text_chars": len(text), "mentions": len(mentions), "windows": []}
    if not mentions:
        out["note"] = "name never appears in the page text (only in tags or attributes); first part of the text is included instead"
        out["text_head"] = text[:max_chars]
        return out

    ranges = []                                   # [start_char, end_char, mention_count]
    for m in mentions:
        wi = max(bisect.bisect_right(starts, m.start()) - 1, 0)
        lo = spans[max(wi - words, 0)][0] if spans else m.start()
        hi_w = min(wi + words, len(spans) - 1)
        hi = spans[hi_w][1] if spans else m.end()
        lo = max(lo, m.start() - max_chars)
        hi = min(hi, m.end() + max_chars)
        if ranges and lo <= ranges[-1][1]:        # overlaps (or touches) the previous window -> merge
            ranges[-1][1] = max(ranges[-1][1], hi)
            ranges[-1][2] += 1
        else:
            ranges.append([lo, hi, 1])
    kept = ranges[:12]
    out["windows"] = [{"mentions": n, "text": text[a:b]} for a, b, n in kept]
    if len(ranges) > len(kept):
        out["windows_dropped"] = len(ranges) - len(kept)
    return out


def is_hit(kind: str, name: str, resp: dict, target: dict):
    """API: the name appears in the response. Page: the page exists (2xx, not blocked, not bounced elsewhere)."""
    if not resp.get("ok"):
        return False, None, resp.get("error")
    body = resp["body"]; status = resp["status"]
    blocked = detect_block(status, body.lower(), resp["headers"])
    if blocked:
        return False, blocked, None
    if kind == "api":
        return (name.lower() in body.lower()), None, None
    final = resp["final_url"]
    away = (not target.get("allow_redirect") and final != resp.get("req_url")
            and name.lower() not in unquote(final).lower())
    return (200 <= status < 300 and not away), None, ("redirected_away" if away else None)


async def run_site(session, sem, target: dict, names: list, max_attempts: int, delay: float,
                   words: int = 100, max_chars: int = 3000) -> dict:
    site = target.get("site") or target.get("url_template", "?")
    kind = target.get("type", "page")
    tpl = target.get("url_template", "")
    res = {"site": site, "type": kind, "url_template": tpl, "hit": False, "hit_name": None, "attempts": []}
    if "{username}" not in tpl or not tpl.startswith(("http://", "https://")):
        return {**res, "error": "url_template must start with https:// and contain {username}"}
    if not safe_target(tpl):
        return {**res, "error": "refused: internal or invalid host"}

    order = list(dict.fromkeys((target.get("names") or []) + names))[: int(target.get("max_attempts", max_attempts))]
    blocks_in_row = 0
    errors_in_row = 0
    site_start = time.perf_counter()
    for name in order:
        if time.perf_counter() - site_start > float(target.get("budget", SITE_BUDGET)):
            res["note"] = "stopped: time budget for this site used up"
            return res
        url = build_url(tpl, name)
        async with sem:
            resp = await fetch(session, url)
        resp["req_url"] = url
        if resp.get("ok"):
            errors_in_row = 0
        else:
            errors_in_row += 1
            if errors_in_row >= ERROR_STOP:
                res["attempts"].append({"name": name, "status": None, "ms": resp.get("ms"), "blocked": None, "note": resp.get("error")})
                res["note"] = f"gave up after {ERROR_STOP} failed requests in a row ({resp.get('error')})"
                return res
        hit, blocked, note = is_hit(kind, name, resp, target)
        res["attempts"].append({"name": name, "status": resp.get("status"), "ms": resp.get("ms"),
                                "blocked": blocked, "note": note or resp.get("error")})
        if hit:
            res.update(hit=True, hit_name=name, hit_url=url, status=resp["status"], final_url=resp["final_url"],
                       ms=resp["ms"], truncated=resp["truncated"])
            if kind == "api":
                res["response"] = resp["body"]
            else:
                res["response"] = extract_name_windows(resp["body"], name, int(target.get("words", words)), int(target.get("max_chars", max_chars)))
                if target.get("full_body"):
                    res["full_body"] = resp["body"]
            # control request: does the site "hit" for a name that cannot exist?
            fake = "zq" + secrets.token_hex(4)
            async with sem:
                ctl = await fetch(session, build_url(tpl, fake))
            ctl["req_url"] = build_url(tpl, fake)
            if ctl.get("ok"):
                ctl_hit, ctl_block, _ = is_hit(kind, fake, ctl, target)
                if ctl_hit and not ctl_block:
                    res["warning"] = ("echoes any name back, so this hit is unreliable" if kind == "api"
                                      else "returns a normal page for any name (soft 404), so this hit is unreliable")
            return res
        if blocked:
            blocks_in_row += 1
            res["blocked_reason"] = blocked
            if blocks_in_row >= BLOCK_STOP:
                res["note"] = f"gave up after {BLOCK_STOP} blocked tries in a row"
                return res
        else:
            blocks_in_row = 0
        await asyncio.sleep(delay)
    res["note"] = res.get("note") or "no name hit"
    return res


def sse(event: str, data: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/run")
async def run(request: Request):
    if API_KEY and request.headers.get("x-api-key", "") != API_KEY:
        raise HTTPException(status_code=401, detail="missing or wrong API key")
    body = await request.json()
    targets = body.get("targets") or []
    names = [n.strip() for n in (body.get("names") or DEFAULT_NAMES) if n and n.strip()]
    max_attempts = max(1, min(int(body.get("max_attempts", 25)), 100))
    delay = max(0.0, min(float(body.get("delay", DELAY)), 5.0))
    words = max(10, min(int(body.get("words", 100)), 500))
    max_chars = max(500, min(int(body.get("max_chars", 3000)), 20000))
    if not isinstance(targets, list) or not targets:
        raise HTTPException(status_code=400, detail="targets must be a non-empty list")

    async def gen():
        t0 = time.time()
        q: asyncio.Queue = asyncio.Queue()
        sem = asyncio.Semaphore(CONCURRENCY)
        tasks = []
        yield sse("start", {"total": len(targets), "names": len(names), "max_attempts": max_attempts})
        try:
            async with AsyncSession(impersonate=IMPERSONATE) as session:
                async def worker(t):
                    try:
                        await q.put(await run_site(session, sem, t, names, max_attempts, delay, words, max_chars))
                    except Exception as e:
                        await q.put({"site": t.get("site", "?"), "hit": False, "attempts": [], "error": f"{type(e).__name__}: {e}"})
                tasks = [asyncio.create_task(worker(t)) for t in targets]
                for _ in targets:
                    while True:
                        try:
                            res = await asyncio.wait_for(q.get(), 15)
                            break
                        except asyncio.TimeoutError:
                            yield ": ping\n\n"          # keeps the connection open through proxies
                    yield sse("site", res)
            yield sse("done", {"seconds": round(time.time() - t0, 1)})
        finally:
            for t in tasks:
                t.cancel()

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ---------------------------------------------------------------- page
INDEX_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Response Harvester</title>
<style>
body{font-family:system-ui,sans-serif;max-width:980px;margin:22px auto;padding:0 14px;background:#0f1115;color:#e6e6e6}
textarea,input{background:#1a1d24;color:#eee;border:1px solid #333;border-radius:6px;padding:8px;font-family:ui-monospace,monospace;font-size:12px}
textarea{width:100%;box-sizing:border-box}button{padding:8px 16px;border:0;border-radius:6px;background:#3b82f6;color:#fff;cursor:pointer;margin-right:6px}
button.sec{background:#374151}button:disabled{opacity:.4;cursor:default}
.row{display:flex;gap:14px;flex-wrap:wrap}.row>div{flex:1;min-width:300px}label{font-size:12px;color:#9aa4b5}
.item{background:#1a1d24;border:1px solid #2a2f3a;border-radius:8px;padding:8px 12px;margin:6px 0;font-size:13px}
.hit{border-left:4px solid #22c55e}.miss{border-left:4px solid #6b7280}.blk{border-left:4px solid #f59e0b}.err{border-left:4px solid #ef4444}
.muted{color:#8a93a3;font-size:12px}.warn{color:#f0b429;font-size:12px}
</style></head><body>
<h2>Response Harvester</h2>
<div class="row">
 <div><label>Targets (JSON list)</label>
 <textarea id="targets" rows="12">[
  {"site":"gitee.com","type":"api","url_template":"https://gitee.com/api/v5/users/{username}"},
  {"site":"cnblogs.com","type":"page","url_template":"https://home.cnblogs.com/u/{username}/"}
]</textarea></div>
 <div><label>Names, one per line (tried in order, stops at the first hit per site)</label>
 <textarea id="names" rows="12">bear
admin
test
john
alex
mike
david
chris
sam
max
ryan
jake
kevin
mark
dave
tom
jack
sara
anna
emma</textarea></div>
</div>
<p><label>Max tries per site</label> <input id="maxa" type="number" value="25" style="width:70px">
 <label>Pause between tries (s)</label> <input id="delay" type="number" step="0.1" value="0.3" style="width:70px">
 <label>Words around the name</label> <input id="words" type="number" value="100" style="width:70px">
 <label>Max characters each side</label> <input id="maxc" type="number" value="3000" style="width:80px">
 <label>API key (if set)</label> <input id="key" type="password" style="width:140px"></p>
<p><button id="go" onclick="run()">Run</button><button class="sec" id="stop" onclick="stopRun()" disabled>Stop</button>
<button class="sec" id="dl" onclick="download()" disabled>Download results</button></p>
<p id="stat" class="muted"></p><div id="list"></div>
<script>
const $=id=>document.getElementById(id);let ctl=null,results=[],total=0,t0=0,timer=null,meta={};
function stat(extra){const h=results.filter(r=>r.hit).length,b=results.filter(r=>!r.hit&&r.blocked_reason).length;
 $('stat').textContent=`${results.length}/${total} sites · ${h} hits · ${b} blocked · ${((Date.now()-t0)/1000).toFixed(1)}s`+(extra||'')}
function add(r){const d=document.createElement('div');
 d.className='item '+(r.hit?'hit':(r.error?'err':(r.blocked_reason?'blk':'miss')));
 const t=document.createElement('div');
 t.textContent=r.site+' ('+r.type+') — '+(r.hit?('HIT with "'+r.hit_name+'" after '+r.attempts.length+' tr'+(r.attempts.length==1?'y':'ies')):(r.error||r.note||'no hit'));
 d.append(t);
 if(r.warning){const w=document.createElement('div');w.className='warn';w.textContent='⚠ '+r.warning;d.append(w)}
 if(r.blocked_reason){const w=document.createElement('div');w.className='muted';w.textContent='blocked: '+r.blocked_reason;d.append(w)}
 $('list').prepend(d)}
async function run(){let targets;try{targets=JSON.parse($('targets').value)}catch(e){alert('Targets is not valid JSON: '+e.message);return}
 const names=$('names').value.split('\\n').map(s=>s.trim()).filter(Boolean);
 results=[];total=targets.length;$('list').replaceChildren();t0=Date.now();
 meta={started:new Date().toISOString(),names};
 $('go').disabled=true;$('stop').disabled=false;$('dl').disabled=true;ctl=new AbortController();
 timer=setInterval(()=>stat(),500);
 try{const resp=await fetch('/run',{method:'POST',signal:ctl.signal,headers:{'Content-Type':'application/json','x-api-key':$('key').value},
   body:JSON.stringify({targets,names,max_attempts:+$('maxa').value,delay:+$('delay').value,words:+$('words').value,max_chars:+$('maxc').value})});
  if(!resp.ok){alert('Server said '+resp.status+': '+await resp.text());throw new Error('http '+resp.status)}
  const rd=resp.body.getReader(),dec=new TextDecoder();let buf='';
  while(true){const {done,value}=await rd.read();if(done)break;buf+=dec.decode(value,{stream:true});
   let i;while((i=buf.indexOf('\\n\\n'))>=0){const block=buf.slice(0,i);buf=buf.slice(i+2);
    let ev='message',data='';for(const ln of block.split('\\n')){if(ln.startsWith('event:'))ev=ln.slice(6).trim();else if(ln.startsWith('data:'))data+=ln.slice(5).trim()}
    if(!data)continue;let j;try{j=JSON.parse(data)}catch(e){continue}
    if(ev==='site'){results.push(j);add(j);stat();$('dl').disabled=false}
    else if(ev==='done'){stat(' · finished in '+j.seconds+'s')}}}
 }catch(e){if(e.name!=='AbortError')$('stat').textContent+=' · stopped: '+e.message}
 clearInterval(timer);$('go').disabled=false;$('stop').disabled=true;$('dl').disabled=!results.length}
function stopRun(){if(ctl)ctl.abort()}
function download(){const out={generated_at:new Date().toISOString(),names:meta.names,sites:results.length,
  hits:results.filter(r=>r.hit).length,results};
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(out,null,1)],{type:'application/json'}));
 a.download='harvest_'+new Date().toISOString().slice(0,16).replace(/[:T]/g,'-')+'.json';a.click()}
</script></body></html>"""


@app.get("/", response_class=HTMLResponse)
def home():
    return INDEX_HTML

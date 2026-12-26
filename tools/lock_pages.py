"""Lock or unlock the teacher pages that hold answer keys.

The whole page is encrypted (AES-256-GCM, key from the password with PBKDF2-SHA256),
so the answers cannot be read in the page source. The password is never stored here.

  LOCK_PW='...' python3 tools/lock_pages.py lock             lock every page with answers that is not locked yet
  LOCK_PW='...' python3 tools/lock_pages.py unlock OUTDIR    write readable copies to OUTDIR (keep OUTDIR outside the repo)
  LOCK_PW='old' NEW_PW='new' python3 tools/lock_pages.py change

Capital letters, spaces and hyphens in the password do not matter.
Lock again before every commit: never commit an unlocked page.
"""
import base64, glob, html, json, os, re, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SALT = b"Gr8Teachers-Assessments-lock-v1"
ITER = 600000
MARK = '<meta name="teacher-lock" content="1">'
EXTRA = ["22638VIC_EAL_1/VU22353/assessment_2_part2.html"]
b64 = lambda b: base64.b64encode(b).decode()

def key(pw):
    pw = re.sub(r"[\s-]", "", pw).lower()
    if len(pw) < 12: sys.exit("Password missing or too short (12 letters or more).")
    return PBKDF2HMAC(SHA256(), 32, SALT, ITER).derive(pw.encode())

def pages():
    out = []
    for f in sorted(glob.glob(ROOT + "/**/*.html", recursive=True)):
        r = os.path.relpath(f, ROOT).replace(os.sep, "/")
        if r.startswith("Practice/") or r.endswith(("_student.html", "index.html")): continue
        s = read(f)
        if MARK in s or "const KEY = {" in s or r in EXTRA: out.append(f)
    return out

def read(f):
    with open(f, encoding="utf-8", newline="") as h: return h.read()
def write(f, s):
    os.makedirs(os.path.dirname(f), exist_ok=True)
    with open(f, "w", encoding="utf-8", newline="") as h: h.write(s)

def lock(s, k):
    iv = os.urandom(12)
    title = html.unescape(re.search(r"<title>(.*?)</title>", s, re.S).group(1)).strip()
    return (TEMPLATE.replace("%TITLE%", html.escape(title)).replace("%SALT%", b64(SALT))
            .replace("%ITER%", str(ITER)).replace("%IV%", b64(iv))
            .replace("%DATA%", b64(AESGCM(k).encrypt(iv, s.encode(), None))))

def unlock(s, k):
    iv = base64.b64decode(re.search(r'data-iv="([^"]+)"', s).group(1))
    d = base64.b64decode(re.search(r'<script type="text/plain" id="locked"[^>]*>([^<]+)<', s).group(1))
    return AESGCM(k).decrypt(iv, d, None).decode()

TEMPLATE = """<!DOCTYPE html>
<html lang="en-AU">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
""" + MARK + """
<title>%TITLE%</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:#E7F7F9;color:#22272B;font:18px/1.5 Calibri,Carlito,Arial,sans-serif;display:flex;align-items:center;justify-content:center;padding:16px}
main{width:100%;max-width:440px;background:#fff;border-top:6px solid #2E808E;border-radius:12px;padding:28px}
h1{margin:0 0 4px;font-size:26px;color:#0B3F47}
p{margin:0 0 16px}
label{display:block;font-weight:700;margin-bottom:6px}
input[type=password],input[type=text]{width:100%;font:inherit;padding:12px;border:2px solid #2E808E;border-radius:8px}
.show{display:flex;gap:8px;align-items:center;font-weight:400;margin:10px 0 16px}
.show input{width:20px;height:20px}
button{width:100%;font:inherit;font-weight:700;padding:13px;border:0;border-radius:8px;background:#0B3F47;color:#fff;cursor:pointer}
button:disabled{opacity:.6}
:focus-visible{outline:3px solid #8CDBE5;outline-offset:2px}
#msg{min-height:1.5em;margin:12px 0 0;color:#8B0000;font-weight:700}
a{color:#0B3F47}
</style>
</head>
<body>
<main>
<h1>Teachers only</h1>
<p>%TITLE%</p>
<form id="f">
<label for="pw">Teacher password</label>
<input type="password" id="pw" autocomplete="current-password" autocapitalize="none" spellcheck="false" autofocus>
<label class="show"><input type="checkbox" id="see"> Show the password</label>
<button type="submit" id="go">Open</button>
<p id="msg" role="alert"></p>
</form>
<p>Students: scan the code your teacher shows you.</p>
<a href="../../">Home</a>
</main>
<script type="text/plain" id="locked" data-salt="%SALT%" data-iter="%ITER%" data-iv="%IV%">%DATA%</script>
<script>
(function () {
  var $ = function (i) { return document.getElementById(i); }, L = $("locked"), NAME = "eal_teacher_key";
  var bytes = function (s) { return Uint8Array.from(atob(s), function (c) { return c.charCodeAt(0); }); };
  function saved(v) { try { if (v === undefined) return sessionStorage.getItem(NAME); if (v === null) sessionStorage.removeItem(NAME); else sessionStorage.setItem(NAME, v); } catch (e) {} return null; }
  async function open(raw) {
    var k = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
    var page = new TextDecoder().decode(await crypto.subtle.decrypt({name: "AES-GCM", iv: bytes(L.dataset.iv)}, k, bytes(L.textContent.trim())));
    if (document.readyState !== "complete") await new Promise(function (r) { window.addEventListener("load", function () { setTimeout(r, 0); }); });
    saved(btoa(String.fromCharCode.apply(null, new Uint8Array(raw))));
    document.open(); document.write(page); document.close();
  }
  $("see").addEventListener("change", function () { $("pw").type = this.checked ? "text" : "password"; });
  $("f").addEventListener("submit", async function (e) {
    e.preventDefault();
    var pw = $("pw").value.replace(/[\\s-]/g, "").toLowerCase();
    if (!pw) { $("msg").textContent = "Type the password."; return; }
    if (!window.crypto || !crypto.subtle) { $("msg").textContent = "This browser cannot open the page. Use Chrome, Edge or Safari."; return; }
    $("go").disabled = true; $("go").textContent = "Opening ..."; $("msg").textContent = "";
    try {
      var base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveBits"]);
      await open(await crypto.subtle.deriveBits({name: "PBKDF2", hash: "SHA-256", salt: bytes(L.dataset.salt), iterations: +L.dataset.iter}, base, 256));
    } catch (err) {
      $("go").disabled = false; $("go").textContent = "Open";
      $("msg").textContent = "That password is not right. Try again."; $("pw").select();
    }
  });
  var s = saved();
  if (s && window.crypto && crypto.subtle) {
    $("go").disabled = true; $("go").textContent = "Opening ...";
    open(bytes(s).buffer).catch(function () { saved(null); $("go").disabled = false; $("go").textContent = "Open"; });
  }
})();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd not in ("lock", "unlock", "change"): sys.exit(__doc__)
    k = key(os.environ.get("LOCK_PW", "")); n = 0
    done = [f for f in pages() if MARK in read(f)]
    for f in done: unlock(read(f), k)   # stops here if the password is wrong
    if cmd == "lock":
        for f in pages():
            s = read(f)
            if MARK not in s:
                t = lock(s, k); assert unlock(t, k) == s; write(f, t); n += 1
    elif cmd == "unlock":
        out = os.path.abspath(sys.argv[2])
        if (out + os.sep).startswith(ROOT + os.sep): sys.exit("Choose a folder outside the repo.")
        for f in done: write(os.path.join(out, os.path.relpath(f, ROOT)), unlock(read(f), k)); n += 1
    else:
        k2 = key(os.environ.get("NEW_PW", ""))
        for f in done: write(f, lock(unlock(read(f), k), k2)); n += 1
    print(cmd, n, "pages")

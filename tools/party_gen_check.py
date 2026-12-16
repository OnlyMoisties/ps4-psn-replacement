# Which PS4 party generation does a firmware use?
#   python party_gen_check.py <console ip>            (jailbroken console with GoldHEN FTP on 2121 - pulls the party module once)
#   python party_gen_check.py path\to\eboot.bin        (an already-decrypted NPXS21002 eboot.bin)
# Read-only: one FTP download, nothing written to the console.
import ftplib, io, os, re, sys

def load(arg):
    if os.path.isfile(arg):
        return open(arg, "rb").read(), arg
    f = ftplib.FTP(); f.connect(arg, 2121, timeout=20); f.login()
    b = io.BytesIO(); f.retrbinary("RETR /system/vsh/app/NPXS21002/eboot.bin", b.write)
    fw = "?"
    try:
        s = io.BytesIO(); f.retrbinary("RETR /system/vsh/app/NPXS21002/sce_sys/param.sfo", s.write)
        m = re.search(rb"(\d{2}\.\d{2})", s.getvalue()); fw = m.group(1).decode() if m else "?"
    except Exception:
        pass
    f.quit()
    d = b.getvalue()
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "party_eboot_%s_%s.bin" % (arg.replace(".", "_"), fw.replace(".", "")))
    open(out, "wb").write(d)
    return d, "%s (party app version %s, saved %s)" % (arg, fw, out)

d, src = load(sys.argv[1])
if d[:4] != b"\x7fELF":
    print(src, "-> not a decrypted ELF (pull it through GoldHEN FTP so it comes decrypted)"); sys.exit(1)
v2 = d.count(b"v2/partySessions"); v1 = d.count(b"/v1/partySessions") + d.count(b"/v1/groups/%s/partySessions")
gl = d.count(b"gamingLoungeGroups"); m2 = d.count(b"Matching2"); mir = d.count(b"Miranda")
pv = re.findall(rb'"(\d\.\d\.\d)"', d)
if v2: gen = "GEN 3 - sessionManager v2 (same as 14.02: works with our current path)"
elif v1 or gl: gen = "GEN 2 - sessionManager v1 + group parties (same family as 9.00)"
elif m2: gen = "GEN 1 - NP Matching2 rooms + RUDP voice (same family as 5.05)"
else: gen = "unknown"
print(src)
print("  ->", gen)
print("     v2 refs=%d  v1 refs=%d  groupParty=%d  Matching2=%d  Miranda=%d  size=%d" % (v2, v1, gl, m2, mir, len(d)))

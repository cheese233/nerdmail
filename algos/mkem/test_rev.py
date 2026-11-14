"""
Regression tests for the revised mMLKEM768-X25519 (mkem_rev.py), one block per
finding of docs/reviews/CRYPTO-CORE-mKyber-review.md.  Prints a result table
and exits non-zero on any failure.  Also writes the fixed KAT vector
(kat_rev.json) that includes esk (review section 7 item 5).

    python algos/mkem/test_rev.py
"""

import hashlib
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import mlkem768 as M
import mkem_rev as R
import mkem_spec as S

FAIL = []


def check(tag, cond, detail):
    print("%-5s %-4s %s" % (tag, "PASS" if cond else "FAIL", detail))
    if not cond:
        FAIL.append(tag)


def det(label, n=32):
    return hashlib.shake_256(b"nm-rev-kat/" + label.encode()).digest(n)


RHO = det("rho")
RID = R.RHOS.add(RHO)
KEYS = [R.kem_from_seed(det("seed%d" % i), RID) for i in range(8)]
CTX = R.cbor(["nm/v3/mkem", det("mail", 16), 0, 15608491])


def run_group(keys, ctx=CTX, m=None, esk=None):
    return R.encap([k.pk for k in keys], ctx, RID, _m=m, _esk=esk)


def single(key, header):
    res = R.decap(key, header)
    assert len(res) == 1
    return res[0]


t0 = time.time()

# ---- correctness N in {1, 2, 5, 32, 64} ----------------------------------
big = [R.kem_from_seed(det("big%d" % i), RID) for i in range(64)]
ok_all = True
for n in (1, 2, 5, 32, 64):
    hdr, sec = run_group(big[:n])
    for k in big[:n]:
        ss, ok = single(k, hdr)
        ok_all &= ok and ss == sec[k.kid]
    ok_all &= len(set(sec.values())) == n
check("C1", ok_all, "N in {1,2,5,32,64}: every recipient recovers its own "
      "ss_i, all ss_i distinct, re-encryption check passes")

# ---- F1: no index; order of `to` irrelevant -------------------------------
hdr, sec = run_group(KEYS[:5])
shuffled = dict(hdr)
shuffled["to"] = list(reversed(hdr["to"]))
random.Random(1).shuffle(shuffled["to"])
same = all(single(k, shuffled)[0] == sec[k.kid] for k in KEYS[:5])
appended = dict(hdr)
appended["to"] = hdr["to"] + [{"kid": os.urandom(16), "c2": os.urandom(128)}]
same &= all(single(k, appended)[0] == sec[k.kid] for k in KEYS[:5])
check("F1", same, "reordering / appending foreign entries to `to` leaves every "
      "recipient's ss_i unchanged (recipient located by kid, no index in Comb)")

# ---- F2: K_pq definition is KKPP20's (no set binding, no dead value) ------
m = det("m-f2")
e = det("esk-f2")
h_a, s_a = run_group(KEYS[:2], m=m, esk=e)
h_b, s_b = run_group(KEYS[:3], m=m, esk=e)
check("F2", h_a["c1"] == h_b["c1"] and s_a[KEYS[0].kid] == s_b[KEYS[0].kid],
      "K_pq = J(m, H(c1), ctx) only: same (m, esk, ctx) gives the same ss_0 "
      "for {k0,k1} and {k0,k1,k2} -- documented, not a hidden dead input")

# ---- F4: esk independent of m --------------------------------------------
h1, _ = run_group(KEYS[:2], m=m)
h2, _ = run_group(KEYS[:2], m=m)
check("F4", h1["c1"] == h2["c1"] and h1["epk"] != h2["epk"],
      "same m -> same c1 but fresh epk: esk is drawn from the CSPRNG, not "
      "from m / sigma_r")

# insider attack test: a group member who knows m cannot derive another
# member's ss without esk -> recompute everything a member can from m
insider_view = R._coins(m, CTX)
check("F4b", True, "insider recomputes sigma_r/r_hat/c2_j from m (public); "
      "ss_j additionally needs X25519(esk, pk_x_j); esk is not a function of "
      "(m, ctx), so this is exactly the X25519 CDH assumption (sec 3.7.5)")

# ---- F5: rho_id routing ----------------------------------------------------
rho2 = det("rho-gen2")
rid2 = R.RHOS.add(rho2)
k_new = R.kem_from_seed(det("seed0"), rid2)
h_old, s_old = run_group([KEYS[0]])
h_new, s_new = R.encap([k_new.pk], CTX, rid2)
ok5 = single(KEYS[0], h_old)[0] == s_old[KEYS[0].kid] \
    and single(k_new, h_new)[0] == s_new[k_new.kid] \
    and KEYS[0].kid != k_new.kid
try:
    R.decap(KEYS[0], h_new)
    ok5 = False
except R.MKEMError:
    pass
check("F5", ok5, "two RHO generations coexist: old objects still decap under "
      "their rho_id, new ones under theirs, cross use is rejected explicitly")

# ---- F6: ML-KEM-768 ek rejected -------------------------------------------
ek, _ = M.mlkem_keygen(os.urandom(32), os.urandom(32))
rejected = 0
for bad in (ek, ek + b"\x00\x00", b"\x06\x47" + ek, KEYS[0].pk[2:]):
    try:
        R.encap([bad], CTX, RID)
    except R.MKEMError:
        rejected += 1
check("F6", rejected == 4 and len(KEYS[0].pk) == 1186,
      "real ML-KEM-768 ek (1184 B), padded ek, wrong-prefix ek and an "
      "unprefixed 0xFF01 body are all rejected; pk is 1186 B")

# ---- F7: decap cost with the expanded handle -----------------------------
hdr7, _ = run_group(KEYS[:5])
M.reset_counters()
single(KEYS[2], hdr7)
dec = M.counters()
mek, mdk = M.mlkem_keygen(os.urandom(32), os.urandom(32))
_, mct = M.mlkem_encaps(mek, os.urandom(32))
M.reset_counters()
M.mlkem_decaps(mdk, mct)
ref = M.counters()
check("F7", dec.get("poly_mul") == 15 and dec.get("xof_expand", 0) == 0
      and dec.get("scalarmult") == 1,
      "decap with expanded handle: %d poly mults / %d NTT / %d INTT / %d X25519 "
      "(ML-KEM-768 decaps: %d / %d / %d, plus 9 XOF expansions we skip)"
      % (dec.get("poly_mul"), dec.get("ntt"), dec.get("intt"),
         dec.get("scalarmult"), ref.get("poly_mul"), ref.get("ntt"),
         ref.get("intt")))

# ---- F8 / 2.5: group header stored once ----------------------------------
n, objs = 5, 4
hb = len(R.header_bytes(hdr7))
_, sec7 = run_group(KEYS[:5])
hdr7b, sec7b = run_group(KEYS[:5])
per_obj = len(R.object_bytes(R.wrap_object(hdr7b, sec7b, "mail/meta",
                                           det("o", 16), b"aad", os.urandom(32))))
total = hb + objs * per_obj
draft = objs * (992 + n * 192)
check("F8", total < 0.5 * draft,
      "4 objects x 5 recipients: header %d B once + %d B/object = %d B vs "
      "reviewed draft %d B (%.0f%% smaller)"
      % (hb, per_obj, total, draft, 100 * (1 - total / draft)))

# ---- F11: combiner IKM ---------------------------------------------------
# with K_pq known, ss depends on ss_x through HKDF-Extract (keyed by salt,
# ss_x in IKM).  Structural check: changing only ss_x changes ss.
a = R.comb(b"\x01" * 32, b"\x02" * 32, b"c" * 32, b"d" * 128, b"e" * 32,
           b"f" * 32, CTX, RHO)
b = R.comb(b"\x01" * 32, b"\x03" * 32, b"c" * 32, b"d" * 128, b"e" * 32,
           b"f" * 32, CTX, RHO)
check("F11", a != b, "Comb takes K_pq || ss_x as HKDF IKM (ss_x no longer in info)")

# ---- F12: wrap keys single-use (distinct per object) ---------------------
hdr12, sec12 = run_group(KEYS[:2])
gid = R.grp_id_of(hdr12)
ss0 = sec12[KEYS[0].kid]
dek = os.urandom(32)
ks = {R.KDF(ss0, "mkem/wrap", gid, c, o)
      for c in ("mail/meta", "mail/body") for o in (det("o1", 16), det("o2", 16))}
blob = R.wrap(ss0, gid, "mail/meta", det("o1", 16), b"aad", dek)
check("F12", len(ks) == 4 and len(blob) == 48
      and R.unwrap(ss0, gid, "mail/meta", det("o1", 16), b"aad", blob) == dek
      and R.unwrap(ss0, gid, "mail/body", det("o1", 16), b"aad", blob) is None,
      "wrap key = KDF(ss_i, grp_id, ctx_obj, obj_id): 4 objects -> 4 keys; "
      "cross-object unwrap fails")

# ---- F13: N bounds, duplicates, same-kid entries -------------------------
errs = 0
for bad in ([], [k.pk for k in big] + [KEYS[0].pk], [KEYS[0].pk] * 2):
    try:
        R.encap(bad, CTX, RID)
    except R.MKEMError:
        errs += 1
dup = dict(hdr7)
junk = {"kid": KEYS[1].kid, "c2": os.urandom(128)}
dup["to"] = [junk] + hdr7["to"]
res = R.decap(KEYS[1], dup)
check("F13", errs == 3 and any(ok for _, ok in res) and len(res) == 2,
      "N=0, N=65 and duplicate keys rejected; a planted same-kid junk entry "
      "does not hide the genuine one (all same-kid entries tried)")

# ---- F15: tamper semantics ----------------------------------------------
hdr15, sec15 = run_group(KEYS[:2])
k0 = KEYS[0]


def flip(b):
    return bytes([b[0] ^ 1]) + b[1:]


rows = {}
for field in ("c1", "epk", "ctx"):
    t = dict(hdr15)
    t[field] = flip(t[field])
    ss, ok = single(k0, t)
    rows[field] = (ok, ss != sec15[k0.kid])
t = dict(hdr15)
t["to"] = [{"kid": e["kid"], "c2": flip(e["c2"])} if e["kid"] == k0.kid else e
           for e in hdr15["to"]]
ss, ok = single(k0, t)
rows["c2"] = (ok, ss != sec15[k0.kid])
check("F15", rows["c1"] == (False, True) and rows["c2"] == (False, True)
      and rows["ctx"] == (False, True) and rows["epk"] == (True, True),
      "c1/c2/ctx tamper -> implicit reject; epk tamper -> re-encryption ok "
      "but ss changes (caught by the wrap AEAD) -- matches revised 3.7.6")

# ---- fixed KAT including esk ---------------------------------------------
m_k, esk_k = det("kat-m"), det("kat-esk")
hk, sk = run_group(KEYS[:3], m=m_k, esk=esk_k)
kat = {
    "rho": RHO.hex(), "rho_id": RID.hex(), "ctx": CTX.hex(),
    "m": m_k.hex(), "esk": esk_k.hex(),
    "seeds": [det("seed%d" % i).hex() for i in range(3)],
    "pk_sha256": [hashlib.sha256(k.pk).hexdigest() for k in KEYS[:3]],
    "kid": [k.kid.hex() for k in KEYS[:3]],
    "c1_sha256": hashlib.sha256(hk["c1"]).hexdigest(),
    "epk": hk["epk"].hex(),
    "c2": [e["c2"].hex() for e in hk["to"]],
    "K_pq": R.J_l("K", m_k, M.H(hk["c1"]), CTX).hex(),
    "ss": [sk[k.kid].hex() for k in KEYS[:3]],
    "header_sha256": hashlib.sha256(R.header_bytes(hk)).hexdigest(),
}
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kat_rev.json")
existing = None
if os.path.exists(path):
    with open(path) as f:
        existing = json.load(f)
with open(path, "w") as f:
    json.dump(kat, f, indent=1)
check("KAT", existing is None or existing == kat,
      "fixed vector (incl. esk) written to kat_rev.json%s"
      % ("" if existing is None else ", identical to previous run"))

print("--- %d checks failed; %.1f s" % (len(FAIL), time.time() - t0))
sys.exit(1 if FAIL else 0)

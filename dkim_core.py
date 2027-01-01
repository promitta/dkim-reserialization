"""Minimal DKIM header-signature verifier (RFC 6376 §3.4, §3.5, §3.7) and lab signer.

Checks only the b= signature over the canonicalized header fields. The body hash (bh=) is not
checked: list software edits bodies, and the rewrite under study touches headers only.
Header fields are (lower-case name, full field text as str with CRLF line ends, surrogateescape).
"""
import base64, hashlib, re, subprocess
from email import policy
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding

WRITERS = {
    "smtp": policy.SMTP,                                    # refold_source='long', 78 columns
    "smtp_refold_none": policy.SMTP.clone(refold_source="none"),
    "smtp_no_limit": policy.SMTP.clone(max_line_length=None),
    "compat32": policy.compat32.clone(linesep="\r\n"),
}


def b(text):
    return text.encode("ascii", "surrogateescape")


def canon(text, how):
    if how == "simple":
        return b(text)
    name, _, value = text.partition(":")
    value = re.sub(r"\r?\n", "", value)
    value = re.sub(r"[ \t]+", " ", value).strip(" ")
    return b(name.strip().lower() + ":" + value + "\r\n")


def tags(text):
    out = {}
    for part in text.partition(":")[2].split(";"):
        k, sep, v = part.partition("=")
        if sep:
            out[re.sub(r"\s+", "", k)] = v
    return out


def hash_input(fields, i, how):
    t = tags(fields[i][1])
    names = [h.lower() for h in re.sub(r"\s+", "", t.get("h", "")).split(":") if h]
    pools = {}
    for j, (n, _) in enumerate(fields):
        if j != i:
            pools.setdefault(n, []).append(j)
    data = b""
    for h in names:
        if pools.get(h):
            data += canon(fields[pools[h].pop()][1], how)  # bottom-up instance selection
    name, _, value = fields[i][1].partition(":")
    value = re.sub(r"((?:^|;)[ \t\r\n]*b[ \t\r\n]*=)[^;]*", r"\1", value)  # b= value -> empty
    sig = canon(name + ":" + value, how)
    return data + (sig[:-2] if sig.endswith(b"\r\n") else sig)


def params(text):
    t = tags(text)
    s = re.sub(r"\s+", "", t.get("s", "")).lower()
    d = re.sub(r"\s+", "", t.get("d", "")).lower()
    a = re.sub(r"\s+", "", t.get("a", "")).lower()
    c = re.sub(r"\s+", "", t.get("c", "")).lower() or "simple/simple"
    return dict(s=s, d=d, a=a, hcanon=c.split("/")[0] or "simple", b=re.sub(r"\s+", "", t.get("b", "")))


def verify(fields, i, key):
    """key: loaded public key or None. Returns pass, fail, malformed, unsupported or nokey."""
    p = params(fields[i][1])
    if p["a"] not in ("rsa-sha256", "rsa-sha1", "ed25519-sha256"):
        return "unsupported"
    if p["hcanon"] not in ("simple", "relaxed"):
        return "malformed"
    try:
        sig = base64.b64decode(p["b"], validate=True)
    except Exception:
        return "malformed"
    if not sig:
        return "malformed"
    if key is None:
        return "nokey"
    data = hash_input(fields, i, p["hcanon"])
    try:
        if p["a"] == "ed25519-sha256":
            key.verify(sig, hashlib.sha256(data).digest())
        else:
            key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256() if p["a"] == "rsa-sha256" else hashes.SHA1())
        return "pass"
    except (InvalidSignature, TypeError, ValueError, AttributeError):
        return "fail"


def load_key(record):
    """Parse a DKIM key TXT record. Returns key, 'revoked' or None."""
    t = {}
    for part in record.split(";"):
        k, sep, v = part.partition("=")
        if sep:
            t[k.strip().lower()] = re.sub(r"\s+", "", v)
    if "p" not in t:
        return None
    if not t["p"]:
        return "revoked"
    try:
        raw = base64.b64decode(t["p"], validate=True)
        if t.get("k", "rsa").lower() == "ed25519":
            return ed25519.Ed25519PublicKey.from_public_bytes(raw)
        try:
            return serialization.load_der_public_key(raw)
        except ValueError:
            pem = b"-----BEGIN RSA PUBLIC KEY-----\n" + base64.encodebytes(raw) + b"-----END RSA PUBLIC KEY-----\n"
            return serialization.load_pem_public_key(pem)
    except Exception:
        return None


def dns_key(s, d):
    """Look up s._domainkey.d with dig. Returns key, 'revoked', 'nokey' or 'dnserror'."""
    name = f"{s}._domainkey.{d}"
    if not re.fullmatch(r"[a-z0-9_.-]{1,253}", name) or ".." in name:
        return "nokey"
    out = None
    for resolver in ("@1.1.1.1", "@8.8.8.8"):  # the local resolver times out on some names
        try:
            res = subprocess.run(["/usr/bin/dig", resolver, "+short", "+time=3", "+tries=2", "TXT", name],
                                 capture_output=True, text=True, timeout=30).stdout
        except Exception:
            continue
        if ";;" not in res:
            out = res
            break
    if out is None:
        return "dnserror"
    for line in out.splitlines():
        parts = re.findall(r'"((?:[^"\\]|\\.)*)"', line)
        rec = "".join(parts)
        if "p=" in rec:
            k = load_key(rec)
            return k if k is not None else "nokey"
    return "nokey"


def rewrite(text, writer):
    """Apply a writer's fold_binary to one source field (as BytesGenerator does)."""
    pol = WRITERS[writer]
    name, value = pol.header_source_parse(text.splitlines(keepends=True))
    try:
        return pol.fold_binary(name, value).decode("ascii", "surrogateescape")
    except Exception:
        return text


def sign(fields, key, d, s, how, fold, h_names):
    """Lab signer: returns the DKIM-Signature field text (CRLF ends).
    fold=False writes every tag on one line with an unbroken b= (the layout seen from Microsoft 365,
    outlook.com, Yahoo/AOL); fold=True folds between tags and inside b= (the layout seen from Gmail)."""
    sep = ";\r\n\t" if fold else "; "
    head = sep.join(["v=1", "a=rsa-sha256", f"c={how}/relaxed", f"d={d}", f"s={s}", "h=" + ":".join(h_names),
                     "bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hgnRE="]) + sep + "b="
    tmp = fields + [("dkim-signature", "DKIM-Signature: " + head + "\r\n")]
    data = hash_input(tmp, len(tmp) - 1, how)
    sig = base64.b64encode(key.sign(data, padding.PKCS1v15(), hashes.SHA256())).decode()
    value = "\r\n\t ".join(sig[i:i + 64] for i in range(0, len(sig), 64)) if fold else sig
    return "DKIM-Signature: " + head + value + "\r\n"

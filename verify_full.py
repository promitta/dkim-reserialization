"""Full DKIM verification (header signature b= and body hash bh=) of the 29 public archive files,
before and after a real Python parse-and-write round trip with each writer, with per-message outcomes.

For each DKIM-signed message the script:
  1. rebuilds the message as archived (CRLF line ends). If no signature's body hash matches the stored
     body but one matches after undoing mbox ">From " escaping, it uses the unescaped body;
  2. verifies every signature in full (b= over the signed header fields, bh= over the body);
  3. runs BytesParser(policy=W).parsebytes(raw).as_bytes() for each writer W and verifies again;
  4. also verifies the header signature under the per-field model used by verify_real.py, to check
     that model against the real round trip at full scale.
Per message it records whether at least one signature passes in full, and whether one passes whose
d= is aligned with the From domain (equal, or one a subdomain of the other: a conservative
approximation of DMARC relaxed alignment that misses sibling subdomains).

Only aggregate counts are written. Messages, header values, addresses and domains stay in memory;
signer domains are reduced to coarse groups.
usage: python3 -B verify_full.py <out_dir>  |  python3 -B verify_full.py selftest"""
import base64, csv, hashlib, re, signal, subprocess, sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from email.parser import BytesParser
from email.utils import getaddresses
from pathlib import Path

from scan import PILOT, analyse, split_fields, EW
from dkim_core import WRITERS, dns_key, hash_input, params, rewrite, tags, verify
from verify_real import group

HDR_LIMIT = 262144  # same rule as scan.records
ROUNDTRIP_SECONDS = 30


def records_full(stream):
    """Same records and header lines as scan.records, plus the body: yields (header_lines, body_lines) or None."""
    state, hdr, body, size = None, None, None, 0
    for line in stream:
        if line.startswith(b"From "):
            if state == "hdr":
                yield None
            elif state == "body":
                yield hdr, body
            state, hdr, body, size = "hdr", [], [], 0
        elif state == "hdr":
            if line in (b"\n", b"\r\n"):
                state = "body"
            elif size + len(line) > HDR_LIMIT:
                yield None
                state = None
            else:
                hdr.append(line)
                size += len(line)
        elif state == "body":
            body.append(line)
    if state == "hdr":
        yield None
    elif state == "body":
        yield hdr, body


def to_crlf(data):
    return data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def unescape_mbox(body):
    return re.sub(rb"(?m)^>(>*From )", rb"\1", body)


def body_canon(body, how):
    """RFC 6376 §3.4.3 / §3.4.4 on a CRLF body."""
    if how == "relaxed":
        lines = [re.sub(rb"[ \t]+\Z", b"", re.sub(rb"[ \t]+", b" ", ln)) for ln in body.split(b"\r\n")]
        body = re.sub(rb"(?:\r\n)+\Z", b"", b"\r\n".join(lines))
        return body + b"\r\n" if body else b""
    return re.sub(rb"(?:\r\n)+\Z", b"", body) + b"\r\n"


def body_ok(sigtext, body):
    """True/False for the bh= check, None if the tags cannot be used."""
    t = tags(sigtext)
    c = (re.sub(r"\s+", "", t.get("c", "")).lower() or "simple/simple").split("/")
    how = c[1] if len(c) > 1 and c[1] else "simple"
    if how not in ("simple", "relaxed"):
        return None
    data = body_canon(body, how)
    length = re.sub(r"\s+", "", t.get("l", ""))
    if length:
        if not length.isdigit():
            return None
        data = data[:int(length)]
    alg = hashlib.sha1 if params(sigtext)["a"] == "rsa-sha1" else hashlib.sha256
    return base64.b64encode(alg(data).digest()).decode() == re.sub(r"\s+", "", t.get("bh", ""))


def body_canon_name(sigtext):
    c = (re.sub(r"\s+", "", tags(sigtext).get("c", "")).lower() or "simple/simple").split("/")
    return c[1] if len(c) > 1 and c[1] else "simple"


def full_verdict(fields, body, i, key, keystate):
    hb = verify(fields, i, key)
    if hb == "nokey":
        return keystate or "nokey"
    if hb in ("malformed", "unsupported"):
        return hb
    bh = body_ok(fields[i][1], body)
    if bh is None:
        return "malformed"
    return {(True, True): "pass", (True, False): "fail_bh", (False, True): "fail_b", (False, False): "fail_both"}[
        (hb == "pass", bool(bh))]


def fields_of(header_bytes):
    """(name, text) pairs from a CRLF header block, as analyse() builds them."""
    lines = [ln + b"\r\n" for ln in header_bytes.split(b"\r\n")[:-1]]
    out = []
    for fl in split_fields(lines):
        text = b"".join(ln.rstrip(b"\r\n") + b"\r\n" for ln in fl).decode("ascii", "surrogateescape")
        if ":" in text:
            out.append((text.split(":", 1)[0].strip().lower(), text))
    return out


class Timeout(Exception):
    pass


def _alarm(signum, frame):
    raise Timeout()


def roundtrip(raw, w):
    """Real parse-and-write with writer w. Returns (fields, body) or a string outcome."""
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(ROUNDTRIP_SECONDS)
    try:
        out = BytesParser(policy=WRITERS[w]).parsebytes(raw).as_bytes()
    except Timeout:
        return "timeout"
    except Exception:
        return "error"
    finally:
        signal.alarm(0)
    cut = out.find(b"\r\n\r\n")
    if cut < 0:
        return fields_of(out if out.endswith(b"\r\n") else out + b"\r\n"), b""
    return fields_of(out[:cut + 2]), out[cut + 4:]


def from_domain(fields):
    for n, t in fields:
        if n == "from":
            value = re.sub(r"\r\n", "", t.partition(":")[2])
            addrs = [a for _, a in getaddresses([value]) if "@" in a]
            return addrs[0].rpartition("@")[2].strip().strip(">").lower() if addrs else None
    return None


def aligned(d, fd):
    return bool(fd) and bool(d) and (d == fd or fd.endswith("." + d) or d.endswith("." + fd))


def process(hdr_lines, body_lines, keys):
    """Returns (signature rows, model-check rows, message outcome) for one signed message, or None."""
    fields = analyse(hdr_lines)
    if fields is None:
        return "skip"
    fl = [(f["name"], f["text"]) for f in fields if "text" in f]
    sig_idx = [i for i, (n, _) in enumerate(fl) if n == "dkim-signature"]
    if not sig_idx:
        return None
    if body_lines and body_lines[-1] in (b"\n", b"\r\n"):
        body_lines = body_lines[:-1]  # the blank line that separates mbox records
    stored = to_crlf(b"".join(body_lines))
    body, variant = stored, "stored"
    if not any(body_ok(fl[i][1], stored) for i in sig_idx):
        unesc = unescape_mbox(stored)
        if unesc != stored and any(body_ok(fl[i][1], unesc) for i in sig_idx):
            body, variant = unesc, "unescaped"
    raw = to_crlf(b"".join(hdr_lines)) + b"\r\n" + body
    fd = from_domain(fl)

    def key_of(p):
        k = keys.get((p["s"], p["d"]))
        return (None, k) if isinstance(k, str) or k is None else (k, None)

    befores = []
    for i in sig_idx:
        p = params(fl[i][1])
        key, kstate = key_of(p)
        befores.append((i, p, key, kstate, full_verdict(fl, body, i, key, kstate)))

    afters = {}
    model_rows = []
    for w in WRITERS:
        rt = roundtrip(raw, w)
        model_view = [(n, rewrite(t, w)) for n, t in fl]
        res = []
        if isinstance(rt, str):
            res = [rt] * len(befores)
        else:
            out_fields, out_body = rt
            out_idx = [j for j, (n, _) in enumerate(out_fields) if n == "dkim-signature"]
            for k, (i, p, key, kstate, _) in enumerate(befores):
                if k >= len(out_idx):
                    res.append("lost")
                    continue
                j = out_idx[k]
                pa = params(out_fields[j][1])
                v = "malformed" if (pa["s"], pa["d"]) != (p["s"], p["d"]) else full_verdict(out_fields, out_body, j, key, kstate)
                res.append(v)
                # header-only result, real round trip vs per-field model
                rt_b = verify(out_fields, j, key)
                pm = params(model_view[i][1])
                model_b = verify(model_view, i, key) if (pm["s"], pm["d"]) == (p["s"], p["d"]) else "malformed"
                rt_b = rt_b if (pa["s"], pa["d"]) == (p["s"], p["d"]) else "malformed"
                model_rows.append((w, model_b, rt_b))
        afters[w] = res

    sig_rows = []
    for k, (i, p, key, kstate, before) in enumerate(befores):
        sig_rows.append((group(p["d"], p["s"]), params(fl[i][1])["hcanon"], body_canon_name(fl[i][1]), p["a"], before,
                         *[afters[w][k] for w in WRITERS], int(bool(EW.search(rewrite(fl[i][1], "smtp"))))))

    def outcome(verdicts):
        ok = [v == "pass" for v in verdicts]
        return any(ok), any(o and aligned(b[1]["d"], fd) for o, b in zip(ok, befores))

    msg = {"before": outcome([b[4] for b in befores]), "variant": variant}
    for w in WRITERS:
        msg[w] = outcome(afters[w])
    return sig_rows, model_rows, msg


def fetch(url):
    cmd = ["/usr/bin/curl", "-q", "-fsS", "--proto", "=https", "--max-filesize", "80000000",
           "--max-time", "600", "--connect-timeout", "20", url]
    for _ in range(3):  # a failed fetch yields no records, so a retry cannot double count
        digest = hashlib.sha256()

        def stream(lines):
            for x in lines:
                digest.update(x)
                yield x
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
            got = list(records_full(stream(p.stdout)))
            code = p.wait()
        if code == 0:
            return got, digest.hexdigest(), code
    return [], digest.hexdigest(), code


def main(out):
    with PILOT.open(encoding="utf-8") as f:
        sources = list(csv.DictReader(f))
    keys, files = {}, []
    sigs, model, msgs = Counter(), Counter(), Counter()
    for src in sources:
        lg = f"{src['archive']}/{src['source']}/{src['month'][:4]}"
        got, digest, code = fetch(src["url"])
        # key lookups for selectors not seen yet
        need = set()
        for rec in got:
            if rec is None:
                continue
            for line_block in split_fields(rec[0]):
                text = b"".join(line_block).decode("ascii", "surrogateescape")
                if text.lower().startswith("dkim-signature:"):
                    p = params(text)
                    if (p["s"], p["d"]) not in keys:
                        need.add((p["s"], p["d"]))
        with ThreadPoolExecutor(16) as ex:
            keys.update(zip(need, ex.map(lambda sd: dns_key(*sd), need)))
        n = signed = 0
        for rec in got:
            if rec is None:
                continue
            r = process(rec[0], rec[1], keys)
            if r == "skip":
                continue
            n += 1
            msgs[(lg, "messages")] += 1
            if r is None:
                continue
            signed += 1
            sig_rows, model_rows, m = r
            for row in sig_rows:
                sigs[(lg,) + row] += 1
            for row in model_rows:
                model[row] += 1
            msgs[(lg, "signed")] += 1
            msgs[(lg, "unescaped_body")] += m["variant"] == "unescaped"
            msgs[(lg, "before_any")] += m["before"][0]
            msgs[(lg, "before_aligned")] += m["before"][1]
            for w in WRITERS:
                msgs[(lg, f"{w}_any")] += m[w][0]
                msgs[(lg, f"{w}_aligned")] += m[w][1]
                msgs[(lg, f"{w}_lost_any")] += m["before"][0] and not m[w][0]
                msgs[(lg, f"{w}_lost_aligned")] += m["before"][1] and not m[w][1]
        files.append(dict(url=src["url"], curl_exit=code, same_snapshot=int(digest == src["sha256"]),
                          records=n, pilot_records=int(src["records"]), signed=signed))
        print(src["source"], src["month"], n, "pilot", src["records"], "same" if files[-1]["same_snapshot"] else "CHANGED",
              "exit", code, "signed", signed, "selectors", len(keys), flush=True)

    out.mkdir(parents=True, exist_ok=True)
    cols = ["list_group", "signer_group", "header_canon", "body_canon", "alg", "before"] + \
        ["after_" + w for w in WRITERS] + ["sig_header_ew_smtp", "signatures"]
    with (out / "full_sigs.csv").open("w", newline="") as f:
        wr = csv.writer(f, lineterminator="\n")
        wr.writerow(cols)
        for r, c in sorted(sigs.items(), key=lambda kv: (-kv[1], kv[0])):
            wr.writerow(list(r) + [c])
    with (out / "full_model_check.csv").open("w", newline="") as f:
        wr = csv.writer(f, lineterminator="\n")
        wr.writerow(["writer", "per_field_model", "real_roundtrip", "signatures"])
        for r, c in sorted(model.items()):
            wr.writerow(list(r) + [c])
    groups = sorted({k[0] for k in msgs})
    metrics = ["messages", "signed", "unescaped_body", "before_any", "before_aligned"] + \
        [f"{w}_{m}" for w in WRITERS for m in ("any", "aligned", "lost_any", "lost_aligned")]
    with (out / "full_msgs.csv").open("w", newline="") as f:
        wr = csv.writer(f, lineterminator="\n")
        wr.writerow(["list_group"] + metrics)
        for g in groups:
            wr.writerow([g] + [msgs[(g, m)] for m in metrics])
    outcome = Counter("key" if not isinstance(k, str) else k for k in keys.values())
    with (out / "full_keys.csv").open("w", newline="") as f:
        wr = csv.writer(f, lineterminator="\n")
        wr.writerow(["outcome", "selectors"])
        for k, v in outcome.most_common():
            wr.writerow([k, v])
        wr.writerow(["total_selectors", len(keys)])
    with (out / "full_files.csv").open("w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(files[0]), lineterminator="\n")
        wr.writeheader()
        wr.writerows(files)
    print("selector lookups", len(keys), dict(outcome))
    print("saved", out)


def selftest():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key()

    def signed_message(fold, how, body, subject="a short subject"):
        hdr = ("From: Alice <alice@example.org>\r\nTo: list@example.net\r\n"
               "Subject: " + subject + "\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\n"
               "Message-ID: <x@example.org>\r\n")
        fl = fields_of(hdr.encode())
        bh = base64.b64encode(hashlib.sha256(body_canon(to_crlf(body), how)).digest()).decode()
        sep = ";\r\n\t" if fold else "; "
        head = sep.join(["v=1", "a=rsa-sha256", f"c={how}/{how}", "d=example.org", "s=lab",
                         "h=from:to:subject:date:message-id", "bh=" + bh]) + sep + "b="
        tmp = fl + [("dkim-signature", "DKIM-Signature: " + head + "\r\n")]
        sig = base64.b64encode(key.sign(hash_input(tmp, len(tmp) - 1, how), padding.PKCS1v15(), hashes.SHA256())).decode()
        value = "\r\n\t ".join(sig[i:i + 64] for i in range(0, len(sig), 64)) if fold else sig
        sig_field = "DKIM-Signature: " + head + value + "\r\n"
        return (sig_field + hdr).encode().replace(b"\r\n", b"\n")

    def lines(b):
        return b.splitlines(keepends=True)

    keys = {("lab", "example.org"): pub}
    body = b"Hello  there \nFrom the start of a line\n\n\n"
    stored = body.replace(b"\nFrom the", b"\n>From the")  # as an mbox archive stores it
    cases = [
        ("unbroken b=, relaxed", signed_message(False, "relaxed", body), stored,
         {"before": (True, True), "smtp": (False, False), "smtp_refold_none": (True, True),
          "smtp_no_limit": (True, True), "compat32": (True, True)}),
        ("folded b=, simple", signed_message(True, "simple", body), stored,
         {"before": (True, True), "smtp": (True, True), "smtp_refold_none": (True, True),
          "smtp_no_limit": (True, True)}),
        ("folded b=, simple, signed Subject over 78 columns", signed_message(True, "simple", body,
         "word " * 18 + "end"), stored,
         {"before": (True, True), "smtp": (False, False), "smtp_refold_none": (True, True),
          "smtp_no_limit": (True, True), "compat32": (False, False)}),
        ("folded b=, relaxed, signed Subject over 78 columns", signed_message(True, "relaxed", body,
         "word " * 18 + "end"), stored,
         {"before": (True, True), "smtp": (True, True), "smtp_refold_none": (True, True),
          "smtp_no_limit": (True, True), "compat32": (True, True)}),
    ]
    for name, msg, stored_body, want in cases:
        r = process(lines(msg), lines(stored_body + b"\n"), keys)
        sig_rows, model_rows, m = r
        got = {k: m[k] for k in ["before"] + list(WRITERS)}
        assert m["variant"] == "unescaped", (name, m["variant"])
        assert all(got[k] == v for k, v in want.items()), (name, got, sig_rows)
        for w, mb, rb in model_rows:
            assert mb == rb, (name, w, mb, rb)
        print("ok", name, got)
    # body canonicalization examples from RFC 6376 §3.4.5
    assert body_canon(b" C \r\nD \t E\r\n\r\n\r\n", "relaxed") == b" C\r\nD E\r\n"
    assert body_canon(b" C \r\nD \t E\r\n\r\n\r\n", "simple") == b" C \r\nD \t E\r\n"
    assert body_canon(b"", "relaxed") == b"" and body_canon(b"", "simple") == b"\r\n"
    # records_full yields the same header blocks as scan.records
    from scan import records
    mbox = (b"From a\nFrom: x\nDate: y\n\nbody\n\nFrom b\nFrom: z\n\nb2\nFrom c\nFrom: broken header only\n")
    hdrs = [r[0] if r else None for r in records_full(iter(lines(mbox)))]
    assert hdrs == list(records(iter(lines(mbox)))), hdrs
    print("self-test passed")


if __name__ == "__main__":
    if sys.argv[1] == "selftest":
        selftest()
    else:
        main(Path(sys.argv[1]))

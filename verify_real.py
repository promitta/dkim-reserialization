"""Verify real DKIM header signatures in the 29 public archive files, before and after each Python writer.

Pass 1 streams the files and keeps header blocks of DKIM-signed messages in memory only.
Pass 2 looks up each signer's public key in DNS (dig). Pass 3 verifies b= over the header
fields as archived, then over the same fields rewritten by each writer. Only aggregate counts
are written: signer domains are reduced to coarse groups.
usage: python3 -B verify_real.py <out_dir>"""
import csv, hashlib, re, subprocess, sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from scan import PILOT, records, analyse, EW
from dkim_core import WRITERS, dns_key, params, rewrite, verify


def group(d, s):
    if d.endswith(".onmicrosoft.com") or d in ("outlook.com", "hotmail.com", "live.com", "microsoft.com"):
        return "microsoft"
    if re.search(r"(^|\.)(yahoo\.[a-z.]+|aol\.com|ymail\.com|rocketmail\.com)$", d):
        return "yahoo_aol"
    if d in ("gmail.com", "googlemail.com", "google.com") or d.endswith(".gappssmtp.com"):
        return "google"
    if d.endswith("gnu.org"):
        return "gnu"
    if d.endswith("ietf.org"):
        return "ietf"
    if s in ("selector1", "selector2"):
        return "other, Exchange-style selector"
    if s == "google":
        return "other, Google Workspace selector"
    return "other"


def main(out):
    with PILOT.open(encoding="utf-8") as f:
        sources = list(csv.DictReader(f))
    messages, files = [], []
    for src in sources:
        digest = hashlib.sha256()
        p = subprocess.Popen(["/usr/bin/curl", "-q", "-fsS", "--proto", "=https", "--max-time", "600", src["url"]],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

        def stream(lines):
            for x in lines:
                digest.update(x)
                yield x
        n = 0
        for lines in records(stream(p.stdout)):
            fields = analyse(lines) if lines is not None else None
            if fields is None:
                continue
            n += 1
            if any(f["name"] == "dkim-signature" and not f["error"] for f in fields):
                messages.append((src["archive"], [(f["name"], f["text"]) for f in fields if "text" in f]))
        code = p.wait()
        files.append(dict(url=src["url"], exit=code, same_snapshot=int(digest.hexdigest() == src["sha256"]), records=n))
        print(src["source"], src["month"], n, "same" if files[-1]["same_snapshot"] else "CHANGED", "exit", code, flush=True)

    pairs = {(params(t)["s"], params(t)["d"]) for _, fl in messages for n, t in fl if n == "dkim-signature"}
    with ThreadPoolExecutor(16) as ex:
        keys = dict(zip(pairs, ex.map(lambda sd: dns_key(*sd), pairs)))
    key_outcome = Counter("key" if not isinstance(k, str) else k for k in keys.values())
    print("selector lookups", len(pairs), dict(key_outcome), flush=True)

    tally = Counter()
    for archive, fl in messages:
        cache = {}

        def view(w):
            if w not in cache:
                cache[w] = [(n, rewrite(t, w)) for n, t in fl]
            return cache[w]
        for i, (n, t) in enumerate(fl):
            if n != "dkim-signature":
                continue
            p = params(t)
            k = keys.get((p["s"], p["d"]))
            key = None if isinstance(k, str) or k is None else k
            before = verify(fl, i, key)
            if isinstance(k, str) and before == "nokey":
                before = k  # revoked / nokey / dnserror
            row = [archive, group(p["d"], p["s"]), p["hcanon"], p["a"], before]
            for w in WRITERS:
                v = view(w)
                pa = params(v[i][1])
                after = verify(v, i, key) if (pa["s"], pa["d"]) == (p["s"], p["d"]) else "malformed"
                row.append(after)
            row.append(int(bool(EW.search(view("smtp")[i][1]))))  # the signature header itself gains encoded words
            tally[tuple(row)] += 1

    out.mkdir(parents=True, exist_ok=True)
    cols = ["archive", "signer_group", "header_canon", "alg", "before"] + ["after_" + w for w in WRITERS] + ["sig_header_ew_smtp", "signatures"]
    with (out / "verify.csv").open("w", newline="") as f:
        wr = csv.writer(f, lineterminator="\n")
        wr.writerow(cols)
        for r, c in sorted(tally.items(), key=lambda kv: -kv[1]):
            wr.writerow(list(r) + [c])
    with (out / "verify_keys.csv").open("w", newline="") as f:
        wr = csv.writer(f, lineterminator="\n")
        wr.writerow(["outcome", "selectors"])
        for k, v in key_outcome.most_common():
            wr.writerow([k, v])
        wr.writerow(["total_selectors", len(pairs)])
    with (out / "verify_files.csv").open("w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(files[0]), lineterminator="\n")
        wr.writeheader()
        wr.writerows(files)
    print("saved", out)


if __name__ == "__main__":
    main(Path(sys.argv[1]))

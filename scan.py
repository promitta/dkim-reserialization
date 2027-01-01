"""Which real header fields would Python's email.policy.SMTP rewrite, and would that break DKIM?

Streams the 29 public mbox files used by the archive pilot (sample.csv, next to this script).
Nothing is written to disk except aggregate counts: no header values, addresses or identifiers.

Rewrite model: BytesGenerator writes each header as policy.fold_binary(name, value). We apply
exactly that call to every source field (email.policy.SMTP: max_line_length 78,
refold_source 'long', CRLF). validate() checks the per-field model against a real
BytesParser -> as_bytes() round trip on sampled messages.

usage: python3 -B scan.py selftest
       python3 -B scan.py run <out_dir>
"""
import csv, hashlib, re, subprocess, sys
from collections import Counter, defaultdict
from email import policy
from email.parser import BytesParser
from pathlib import Path

PILOT = Path(__file__).resolve().parent / "sample.csv"
WRITE = policy.SMTP
READ = policy.default
EW = re.compile(r"=\?[^?\s]+\?[BbQq]\?[^?\s]*\?=")
LIMIT = 78
MIN_REPORT = 5  # header names seen in fewer fields are pooled as "(other)"


def records(stream):
    """Yield the header-block lines of each mbox record, or None for an unusable record (pilot rules)."""
    buf = None
    size = 0
    for line in stream:
        if line.startswith(b"From "):
            if buf is not None:
                yield None
            buf, size = [], 0
        elif buf is not None:
            if line in (b"\n", b"\r\n"):
                yield buf
                buf = None
            elif size + len(line) > 262144:
                yield None
                buf = None
            else:
                buf.append(line)
                size += len(line)
    if buf is not None:
        yield None


def split_fields(lines):
    cur = None
    for line in lines:
        if line[:1] in (b" ", b"\t") and cur is not None:
            cur.append(line)
        else:
            if cur:
                yield cur
            cur = [line]
    if cur:
        yield cur


def relaxed(text):
    """RFC 6376 relaxed header canonicalization."""
    name, _, value = text.partition(":")
    value = re.sub(r"\r?\n", "", value)
    value = re.sub(r"[ \t]+", " ", value).strip(" ")
    return name.strip().lower() + ":" + value


def dkim_tags(text):
    value = text.partition(":")[2]
    value = re.sub(r"\s+", "", value)
    tags = {}
    for part in value.split(";"):
        k, sep, v = part.partition("=")
        if sep:
            tags[k.lower()] = v
    return tags


def analyse(lines):
    """Return per-field results for one header block, or None if it lacks From/Date."""
    out = []
    for flines in split_fields(lines):
        orig = b"".join(l.rstrip(b"\r\n") + b"\r\n" for l in flines)
        text = orig.decode("ascii", "surrogateescape")
        if ":" not in flines[0].decode("ascii", "surrogateescape"):
            out.append(dict(name="(no colon)", error=1))
            continue
        name, value = READ.header_source_parse(text.splitlines(keepends=True))
        r = dict(name=name.strip().lower(), error=0, orig=orig, text=text,
                 ascii=int(orig.isascii()),
                 long_line=int(any(len(l.rstrip(b"\r\n")) > LIMIT for l in flines)),
                 src_ew=int(bool(EW.search(text))))
        try:
            new = WRITE.fold_binary(name, value)
        except Exception:
            r.update(error=1, new=orig, new_text=text)
            out.append(r)
            continue
        new_text = new.decode("ascii", "surrogateescape")
        r.update(new=new, new_text=new_text,
                 simple_change=int(new != orig),
                 relaxed_change=int(relaxed(new_text) != relaxed(text)),
                 gained_ew=int(len(EW.findall(new_text)) > len(EW.findall(text))))
        out.append(r)
    names = {f["name"] for f in out}
    if "from" not in names or "date" not in names:
        return None
    return out


AUTH = {"dkim-signature", "arc-seal", "arc-message-signature"}
ARCHIVE_ADDED = {"archived-at"}  # written by the IETF archive, not by senders


def category(name):
    if name in AUTH:
        return "auth"
    if name in ARCHIVE_ADDED:
        return "archive_added"
    if name.startswith("x-") or name in {"thread-index", "msip_labels"} or name.startswith("ironport-"):
        return "vendor"
    return "other_standard"


def dkim_verdicts(fields):
    """For each DKIM-Signature: would the rewrite change what it signs (under its own canonicalization)?"""
    res = []
    for i, f in enumerate(fields):
        if f["name"] != "dkim-signature" or f["error"]:
            continue
        tags = dkim_tags(f["text"])
        hcanon = tags.get("c", "simple").split("/")[0].lower() or "simple"
        key = "relaxed_change" if hcanon == "relaxed" else "simple_change"
        pools = defaultdict(list)
        for j, g in enumerate(fields):
            if j != i and not g["error"]:
                pools[g["name"]].append(j)
        chosen = [i]  # the signature field itself is hashed (with b= emptied)
        for h in filter(None, tags.get("h", "").lower().split(":")):
            if pools[h]:
                chosen.append(pools[h].pop())  # instances are taken bottom-up
        hit = [fields[j] for j in chosen if fields[j].get(key)]
        res.append(dict(canon=hcanon, at_risk=int(bool(hit)),
                        by_ew=int(any(g.get("gained_ew") for g in hit)),
                        self_changed=int(bool(fields[i].get(key))),
                        names=sorted({g["name"] for g in hit})))
    return res


def generator_bytes(lines):
    """Header bytes from a real BytesParser -> as_bytes(policy.SMTP) round trip."""
    raw = b"".join(lines) + b"\n"
    msg = BytesParser(policy=READ).parsebytes(raw)
    return msg.as_bytes(policy=WRITE).split(b"\r\n\r\n", 1)[0] + b"\r\n"


def validate(lines, fields):
    return generator_bytes(lines) == b"".join(f["new"] for f in fields if "new" in f)


class Tally:
    def __init__(self):
        self.per_name = defaultdict(Counter)
        self.groups = defaultdict(Counter)
        self.dkim = Counter()
        self.dkim_names = Counter()
        self.files = []

    def add(self, group, fields):
        g = self.groups[group]
        g["messages"] += 1
        msg_flags = Counter()
        for f in fields:
            c = self.per_name[f["name"]]
            c["fields"] += 1
            for k in ("error", "long_line", "src_ew", "simple_change", "relaxed_change"):
                c[k] += f.get(k, 0)
            if f.get("gained_ew"):
                c["gained_ew_ascii" if f["ascii"] else "gained_ew_8bit"] += 1
            for k in ("long_line", "simple_change", "relaxed_change", "error"):
                msg_flags[k] |= f.get(k, 0)
            if f.get("gained_ew") and f["ascii"]:
                msg_flags["gained_ew_ascii"] = 1
            if f.get("gained_ew") and not f["ascii"]:
                msg_flags["gained_ew_8bit"] = 1
        for k, v in msg_flags.items():
            g["msgs_" + k] += v
        # Encoded words from ASCII sources by category. Counts of unbroken tokens do not depend on how the
        # archive folded lines, provided folding whitespace was kept (checked via the DKIM b= tags below).
        cats = {category(f["name"]) for f in fields if f.get("gained_ew") and f["ascii"]}
        for cat in cats:
            g["msgs_ew_" + cat] += 1
        g["msgs_ew_excluding_archive"] += int(bool(cats - {"archive_added"}))
        for f in fields:
            if f["name"] == "dkim-signature" and not f["error"]:
                b = re.search(r"(?:^|;)\s*b=([^;]*)", f["text"].partition(":")[2])
                inner = bool(b and re.search(r"\S\s+\S", b.group(1).strip()))
                self.dkim["b_inner_whitespace" if inner else "b_unbroken"] += 1
        sigs = dkim_verdicts(fields)
        g["msgs_dkim"] += int(bool(sigs))
        g["msgs_dkim_at_risk"] += int(any(s["at_risk"] for s in sigs))
        g["msgs_dkim_at_risk_ew"] += int(any(s["by_ew"] for s in sigs))
        for s in sigs:
            self.dkim["signatures"] += 1
            self.dkim["canon_" + s["canon"]] += 1
            self.dkim["at_risk_" + s["canon"]] += s["at_risk"]
            self.dkim["at_risk_by_ew"] += s["by_ew"]
            self.dkim["self_changed"] += s["self_changed"]
            for n in s["names"]:
                self.dkim_names[n] += 1

    def save(self, out):
        out.mkdir(parents=True, exist_ok=True)
        cols = ["fields", "long_line", "simple_change", "relaxed_change", "gained_ew_ascii",
                "gained_ew_8bit", "src_ew", "error"]
        rows, pooled = [], Counter()
        for name, c in sorted(self.per_name.items(), key=lambda kv: -kv[1]["fields"]):
            if c["fields"] >= MIN_REPORT:
                rows.append(dict(name=name, **{k: c[k] for k in cols}))
            else:
                pooled.update(c)
                pooled["names"] += 1
        rows.append(dict(name=f"(other: {pooled['names']} names)", **{k: pooled[k] for k in cols}))
        write(out / "per_header.csv", rows, ["name"] + cols)
        gcols = sorted({k for c in self.groups.values() for k in c})
        write(out / "per_group.csv", [dict(group=g, **c) for g, c in sorted(self.groups.items())], ["group"] + gcols)
        write(out / "dkim.csv", [dict(metric=k, value=v) for k, v in sorted(self.dkim.items())]
              + [dict(metric="changed_signed_field:" + n, value=v) for n, v in self.dkim_names.most_common()],
              ["metric", "value"])
        write(out / "files.csv", self.files, list(self.files[0]))


def write(path, rows, cols):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, 0) for k in cols})


def run(out):
    with PILOT.open(encoding="utf-8") as f:
        sources = list(csv.DictReader(f))
    t = Tally()
    for s in sources:
        cmd = ["/usr/bin/curl", "-q", "-fsS", "--proto", "=https", "--max-filesize", "80000000",
               "--max-time", "600", "--connect-timeout", "20", s["url"]]
        digest = hashlib.sha256()
        n = skipped = checked = mismatched = 0

        def stream(lines):
            for x in lines:
                digest.update(x)
                yield x

        for attempt in range(3):  # a failed fetch yields no records, so a retry cannot double count
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
                got = []
                for lines in records(stream(p.stdout)):
                    got.append(lines)
                code = p.wait()
            if code == 0:
                break
            digest = hashlib.sha256()
        for lines in got if code == 0 else []:
            fields = analyse(lines) if lines is not None else None
            if fields is None:
                skipped += 1
                continue
            n += 1
            if n % 25 == 1:  # check the per-field model against the real generator
                checked += 1
                mismatched += int(not validate(lines, fields))
            t.add(f"{s['archive']}/{s['source']}/{s['month'][:4]}", fields)
        row = dict(url=s["url"], curl_exit=code, sha256=digest.hexdigest(),
                   same_snapshot=int(digest.hexdigest() == s["sha256"]),
                   records=n, pilot_records=int(s["records"]), skipped=skipped,
                   generator_checked=checked, generator_mismatch=mismatched)
        t.files.append(row)
        print(s["source"], s["month"], n, "pilot", s["records"], "same" if row["same_snapshot"] else "CHANGED",
              "exit", code, "mismatch", mismatched, flush=True)
    t.save(out)
    print("saved", out)


def selftest():
    def block(*hdrs):
        text = "\n".join(["From: a@example.org", "Date: Mon, 1 Jan 2024 00:00:00 +0000", *hdrs]) + "\n"
        return text.encode().splitlines(keepends=True)
    url = "https://lists.example.org/unsubscribe/" + "Ab3dE9fGh1JkLmN0pQrS" * 4
    cases = {
        "short": block("Subject: hi", "Auto-Submitted: auto-replied (vacation)"),
        "long_comment": block("Auto-Submitted: auto-replied (" + "a" * 76 + ")"),
        "list_unsub": block(f"List-Unsubscribe: <{url}>"),
        "dkim": block(f"List-Unsubscribe: <{url}>",
                      "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=s;\n"
                      "\th=from:date:list-unsubscribe; bh=abc=; b=def="),
        "dkim_safe": block("Subject: hi",
                           "DKIM-Signature: v=1; c=relaxed/relaxed; d=example.org; s=s; h=from:subject; bh=a; b=b"),
        "no_space": block("X-Tag:value"),
        "no_date": [b"From: a@example.org\n"],
    }
    r = {k: analyse(v) for k, v in cases.items()}
    by = lambda k, name: next(f for f in r[k] if f["name"] == name)
    assert r["no_date"] is None
    assert not any(f["simple_change"] for f in r["short"])
    assert by("long_comment", "auto-submitted")["gained_ew"] == 1
    assert by("list_unsub", "list-unsubscribe")["gained_ew"] == 1
    v = dkim_verdicts(r["dkim"])
    assert v == [dict(canon="relaxed", at_risk=1, by_ew=1, self_changed=0, names=["list-unsubscribe"])], v
    assert dkim_verdicts(r["dkim_safe"])[0]["at_risk"] == 0
    f = by("no_space", "x-tag")
    assert f["simple_change"] == 1 and f["relaxed_change"] == 0
    for k, lines in cases.items():
        if r[k] is not None:
            assert validate(lines, r[k]), k
    mbox = b"".join(b"From x\n" + b"".join(v) + b"\nbody\nmore\n" for v in cases.values())
    assert sum(1 for x in records(mbox.splitlines(keepends=True))) == len(cases)
    print("self-test passed")


if __name__ == "__main__":
    if sys.argv[1] == "selftest":
        selftest()
    else:
        run(Path(sys.argv[2]))

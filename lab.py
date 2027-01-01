"""Lab: sign synthetic messages in four layouts, rewrite with five Python writers, verify.
No network. Writes results/lab.csv. usage: python3 -B lab.py <out_dir>"""
import csv, re, sys
from email.header import decode_header, make_header
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa
from email import policy
from dkim_core import WRITERS, rewrite, sign, verify

# The lab adds the writer lists.sr.ht 0.72.5 uses for thread export and forwarding (not used on the archives).
WRITERS["smtputf8_998"] = policy.SMTPUTF8.clone(max_line_length=998, linesep="\r\n")

EW = re.compile(r"=\?[^?\s]+\?[BbQq]\?[^?\s]*\?=")
BASE = [
    ("from", "From: Lab Sender <sender@example.org>\r\n"),
    ("to", "To: list@example.net\r\n"),
    ("subject", "Subject: Re: a fairly long subject line that a mail client might write on one single line\r\n"),
    ("date", "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"),
    ("message-id", "Message-ID: <lab-0001@example.org>\r\n"),
]
SHORT_H = ["from", "to", "subject", "date", "message-id"]
LONG_H = SHORT_H + ["cc", "reply-to", "in-reply-to", "references", "content-type", "mime-version",
                    "content-transfer-encoding", "list-id", "list-unsubscribe", "list-unsubscribe-post"]


def repair(text):
    name, _, value = text.partition(":")
    if "?q?" not in value.lower():
        return text
    return name + ": " + str(make_header(decode_header(value))) + "\r\n"


def run(out):
    rows = []
    for bits in (1024, 2048):
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        pub = key.public_key()
        for layout, fold, h in (("unbroken b=", False, SHORT_H), ("folded b=", True, SHORT_H),
                                ("folded b=, long h= list", True, LONG_H)):
            for how in ("relaxed", "simple"):
                sigtext = sign(BASE, key, "example.org", "lab", how, fold, h)
                fields = BASE + [("dkim-signature", sigtext)]
                row = dict(key_bits=bits, layout=layout, header_canon=how, original=verify(fields, len(fields) - 1, pub))
                for w in WRITERS:
                    new = [(n, rewrite(t, w)) for n, t in fields]
                    row[w] = verify(new, len(new) - 1, pub)
                    row[w + "_ew"] = int(any(EW.search(t) for _, t in new))
                # Verifier-side repair as in b4 (commit 366bcd1): decode encoded words in DKIM-Signature only.
                new = [(n, repair(t) if n == "dkim-signature" else t) for n, t in
                       [(n, rewrite(t, "smtp")) for n, t in fields]]
                row["smtp_then_b4_repair"] = verify(new, len(new) - 1, pub)
                rows.append(row)
    out.mkdir(parents=True, exist_ok=True)
    with (out / "lab.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(r["key_bits"], f"{r['layout']:<24}", f"{r['header_canon']:<8}", "orig", r["original"],
              "|", " ".join(f"{w}={r[w]}{'(ew)' if r[w + '_ew'] else ''}" for w in WRITERS),
              "| b4-repair", r["smtp_then_b4_repair"])


if __name__ == "__main__":
    run(Path(sys.argv[1]))

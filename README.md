# Artifact: Re-serialization breaks DKIM

Companion artifact to the preprint "Re-serialization Breaks DKIM: Measuring Exposure to Python's Header Encoding in Public Mail Archives" (Jovin Thariyath, Viswanath M Padmanabhan, January 2027), available on Zenodo: [doi.org/10.5281/zenodo.25860143](https://doi.org/10.5281/zenodo.25860143).

The code is under the MIT licence in `LICENSE`; the result tables in `results/` are under CC BY 4.0.

These scripts measure how Python's `email.policy.SMTP` header rewrite affects DKIM signatures in 29 public mailing-list archive files. They also run the signatures through a controlled sign, rewrite and verify experiment.

## Inputs

`sample.csv` lists the 29 public monthly mbox files (IETF and GNU lists) with their URL, SHA-256 digest and record count. The scripts stream each file with `curl` and check its digest. They parse headers in memory and write only aggregate counts. No message content, address, identifier or header value is stored.

## Requirements

- CPython 3.14.5. Results are pinned to this version, because the email package's folding changes between releases.
- The `cryptography` package (tested with 48).
- `curl`, and `dig` for public DNS key lookups (queries 1.1.1.1, then 8.8.8.8).

## Commands

```
python3 -B scan.py selftest          # unit checks of the per-field rewrite model
python3 -B scan.py run results       # exposure scan: files.csv, per_header.csv, per_group.csv, dkim.csv
python3 -B lab.py results            # lab matrix, incl. lists.sr.ht's 998-column writer: lab.csv (no network)
python3 -B verify_real.py results    # header-signature verification, per-field model: verify*.csv (network + DNS)
python3 -B verify_full.py selftest   # checks of the full verifier (body hash, round trip, mbox unescaping)
python3 -B verify_full.py results    # full verification + real round trip, per signature and per message: full_*.csv (network + DNS)
```

Each network run downloads about 119 MB. The paper's verification results come from `verify_full.py`; `verify_real.py` is the earlier header-only run, kept for comparison. DNS answers vary slightly between runs.

## Results included

| File | Contents |
|---|---|
| `results/files.csv`, `verify_files.csv` | per input file: digest match, record count |
| `results/per_group.csv` | per list and year: messages, signed messages, messages at risk. The "Exposed" column of the paper's Table 1 is `msgs_dkim_at_risk_ew`; `msgs_dkim_at_risk` also counts changes that add no encoded words. |
| `results/dkim.csv` | per-signature exposure totals |
| `results/per_header.csv` | per field name: counts of long lines, changes and added encoded words. Reduced to the fields the paper discusses; the full table lists rare vendor headers that could single out individual senders' setups. |
| `results/verify.csv` | signatures by archive, signer group, canonicalization, algorithm, outcome before, outcome after each writer |
| `results/verify_keys.csv` | DNS key lookup outcomes by selector |
| `results/lab.csv` | lab matrix outcomes |
| `results/full_sigs.csv` | signatures by list, signer group, canonicalization, algorithm: full verdict before and after a real round trip with each writer |
| `results/full_msgs.csv` | per list and year: signed messages, messages with a fully valid (and From-aligned) signature before, and after each writer |
| `results/full_model_check.csv` | header-signature verdict under the per-field model vs the real round trip, per writer |
| `results/full_keys.csv`, `full_files.csv` | DNS key lookup outcomes; per input file digest match and counts |

Signer domains are reduced to provider groups before any count is written.

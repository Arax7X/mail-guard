#!/usr/bin/env python3
"""Check whether other people can send email as your domain (SPF, DMARC and DKIM)."""
import argparse
import base64
import ipaddress
import json
import os
import sys
import urllib.parse

__version__ = "0.1.0"
RANK = {"high": 3, "medium": 2, "low": 1}


def lookup_txt(name):
    """The TXT records of a name, or an empty list when it has none."""
    import dns.resolver
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=10)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    # A broken name inside someone's record has nothing published, and must not end the check.
    except (dns.name.EmptyLabel, dns.name.LabelTooLong, dns.name.NameTooLong):
        return []
    return [b"".join(r.strings).decode("utf-8", "replace") for r in answers]


def spf_records(records):
    return [r for r in records if r.lower() == "v=spf1" or r.lower().startswith("v=spf1 ")]


def check_ranges(terms):
    """Addresses the record lets through that are far too many, or not addresses at all."""
    found = []
    for term in terms:
        kind, _, value = term.lstrip("+").partition(":")
        if kind not in ("ip4", "ip6"):
            continue
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            found.append(("high", "SPF", f"{term} is not a valid address, so the record fails"))
            continue
        if network.prefixlen < (8 if network.version == 4 else 16):
            found.append(("high", "SPF", f"{term} allows a large part of the internet to send as you"))
    return found


def count_lookups(record, lookup, seen, missing):
    """DNS lookups a receiver needs for this record; more than 10 makes SPF fail."""
    total = 0
    has_all = any(t.lower().lstrip("+-~?") == "all" for t in record.split()[1:])
    for term in record.split()[1:]:
        term = term.lower().lstrip("+-~?")
        name = term.split(":", 1)[0].split("/", 1)[0].split("=", 1)[0]
        if name not in {"include", "a", "mx", "ptr", "exists", "redirect"}:
            continue
        total += 1
        if name in {"include", "redirect"} and total <= 20:
            target = term.split(":", 1)[-1] if name == "include" else term.split("=", 1)[-1]
            if target not in seen and "%" not in target:
                seen.add(target)
                inner = spf_records(lookup(target))
                if inner:
                    total += count_lookups(inner[0], lookup, seen, missing)
                # Receivers never follow a redirect when the record ends in "all".
                elif name == "include" or not has_all:
                    missing.append(target)
    return total


def check_spf(domain, lookup):
    records = spf_records(lookup(domain))
    if not records:
        return [("high", "SPF", "no SPF record, so any server may claim to send for you")]
    if len(records) > 1:
        return [("high", "SPF", "more than one SPF record, which receivers treat as an error")]
    found = []
    terms = records[0].lower().split()[1:]
    ending = next((t for t in terms if t.lstrip("+-~?") == "all"), None)
    if ending in {"all", "+all"}:
        found.append(("high", "SPF", "ends in +all, which allows every server on the internet"))
    elif ending == "?all":
        found.append(("medium", "SPF", "ends in ?all, which protects nothing"))
    elif ending is None and not any(t.startswith("redirect=") for t in terms):
        found.append(("medium", "SPF", "has no 'all' at the end, so unlisted servers are not rejected"))
    if any(t.lstrip("+-~?").split(":")[0] == "ptr" for t in terms):
        found.append(("low", "SPF", "uses ptr, which is slow and no longer recommended"))
    found += check_ranges(terms)
    missing = []
    lookups = count_lookups(records[0], lookup, {domain.lower()}, missing)
    for target in missing:
        found.append(("high", "SPF", f"points to {target}, which has no SPF record, so the check fails"))
    if lookups > 10:
        found.append(("high", "SPF", f"needs {lookups} DNS lookups; over 10, SPF stops working"))
    return found


def tags(record):
    return {k.strip().lower(): v.strip() for k, sep, v in (p.partition("=") for p in record.split(";")) if sep}


def find_dmarc(domain, lookup):
    """The DMARC records that apply to a domain, and the name that publishes them."""
    labels = domain.split(".")
    # A subdomain without a record of its own follows the one above it.
    for start in range(max(1, len(labels) - 1)):
        name = ".".join(labels[start:])
        records = [r for r in lookup(f"_dmarc.{name}") if r.startswith("v=DMARC1")]
        if records:
            return records, name
    return [], domain


def dropped_reports(record, source, lookup):
    """Report addresses at another domain that has not agreed to receive them."""
    found = []
    for address in record.get("rua", "").split(","):
        address = address.strip()
        if not address.lower().startswith("mailto:") or "@" not in address:
            continue
        other = address.rsplit("@", 1)[1].split("!")[0].rstrip(".").lower()
        if other == source or other.endswith(f".{source}") or source.endswith(f".{other}"):
            continue
        name = f"{source}._report._dmarc.{other}"
        if not any(r.startswith("v=DMARC1") for r in lookup(name)):
            found.append(("medium", "DMARC", f"reports to {other} are dropped until it publishes {name}"))
    return found


def check_dmarc(domain, lookup):
    records, source = find_dmarc(domain, lookup)
    if not records:
        return [("high", "DMARC", "no DMARC record, so forged mail is not rejected")]
    if len(records) > 1:
        return [("high", "DMARC", "more than one DMARC record, so receivers ignore them all")]
    t = tags(records[0])
    if source != domain:
        t["p"] = t.pop("sp", t.get("p", ""))
    found = []
    policy = t.get("p", "").lower()
    if policy not in {"quarantine", "reject"}:
        found.append(("high" if policy != "none" else "medium", "DMARC",
                      "p=none only watches; forged mail is still delivered" if policy == "none"
                      else "no valid p= policy"))
    elif t.get("sp", "").lower() == "none":
        found.append(("medium", "DMARC", "sp=none leaves your subdomains open to forgery"))
    if t.get("pct", "100") != "100":
        found.append(("low", "DMARC", f"pct={t['pct']} applies the policy to only part of the mail"))
    if "rua" not in t:
        found.append(("low", "DMARC", "no rua= address, so you never see who sends as you"))
    found += dropped_reports(t, source, lookup)
    if source != domain:
        found = [(s, c, f"{m} (inherited from {source})") for s, c, m in found]
    return found


def check_dkim(domain, selector, lookup):
    label = f"DKIM {selector}"
    records = [r for r in lookup(f"{selector}._domainkey.{domain}") if "p=" in r]
    if not records:
        return [("medium", label, "no key published for this selector")]
    t = tags(records[0])
    key = "".join(t.get("p", "").split())
    if not key:
        return [("low", label, "the key is revoked (empty p=)")]
    testing = []
    if "y" in t.get("t", "").split(":"):
        testing = [("low", label, "the key is marked as testing (t=y), so receivers may treat mail as unsigned")]
    if t.get("k", "rsa").lower() != "rsa":
        return testing
    try:
        size = len(base64.b64decode(key, validate=True))
    except ValueError:
        return [("high", label, "the key is not valid base64")]
    # A 1024-bit RSA public key is about 162 bytes, a 2048-bit one about 294.
    if size < 200:
        return [("medium", label, "the RSA key is 1024 bits or less; use 2048")] + testing
    return testing


# The names that large mail providers and common mail software use.
COMMON_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "mail",
                    "dkim", "smtp", "fm1", "fm2", "fm3", "protonmail", "mxvault", "zoho")


def find_dkim(domain, lookup):
    """Check the keys published under well-known selectors."""
    found, any_key = [], False
    for selector in COMMON_SELECTORS:
        if any("p=" in r for r in lookup(f"{selector}._domainkey.{domain}")):
            any_key = True
            found += check_dkim(domain, selector, lookup)
    if not any_key:
        # The selector can be any word, so this is not proof that mail goes unsigned.
        found.append(("low", "DKIM", "no key under the usual selectors; name yours with --selector"))
    return found


def check_mta_sts(domain, lookup):
    if any(r.startswith("v=STSv1") for r in lookup(f"_mta-sts.{domain}")):
        return []
    return [("low", "MTA-STS", "no policy, so mail to you can be forced to travel unencrypted")]


def domain_of(text):
    """The domain in what was typed, which may be a web address or a mail address."""
    text = text.strip()
    if "://" in text:
        text = urllib.parse.urlsplit(text).hostname or ""
    text = text.split("/")[0].rsplit("@", 1)[-1].rstrip(".").lower()
    if not text or any(c.isspace() or c == ":" for c in text) or ".." in text:
        raise ValueError("not a domain name")
    return text


def check(domain, selectors=(), lookup=lookup_txt, find=False):
    domain = domain_of(domain)
    found = check_spf(domain, lookup) + check_dmarc(domain, lookup) + check_mta_sts(domain, lookup)
    for selector in selectors:
        found += check_dkim(domain, selector, lookup)
    if find and not selectors:
        found += find_dkim(domain, lookup)
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(prog="mail-guard", description=__doc__)
    parser.add_argument("domains", nargs="*")
    parser.add_argument("--file", help="file with one domain per line, # for comments")
    parser.add_argument("--selector", action="append", default=[], help="DKIM selector to check (repeatable)")
    parser.add_argument("--find-dkim", action="store_true", help="try the usual selectors when none is named")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    domains = list(args.domains)
    if args.file:
        try:
            with open(args.file, encoding="utf-8-sig") as handle:
                domains += [d for d in (line.split("#")[0].strip() for line in handle) if d]
        except (OSError, UnicodeDecodeError) as error:
            parser.error(str(error))
    if not domains:
        parser.error("give a domain or --file")
    results, failed = [], False
    for domain in domains:
        try:
            domain = domain_of(domain)
            found = check(domain, args.selector, find=True) if args.find_dkim else check(domain, args.selector)
        except Exception as error:  # a DNS failure must not look like a clean result
            print(f"mail-guard: {domain}: {error}", file=sys.stderr)
            failed = True
            continue
        results += [{"domain": domain, "severity": s, "check": c, "problem": m} for s, c, m in found]
        if not args.json:
            print(f"{domain}: {len(found)} finding(s)")
            for s, c, m in sorted(found, key=lambda f: -RANK[f[0]]):
                print(f"  [{s}] {c}: {m}")
    if args.json:
        print(json.dumps(results, indent=2))
    if failed:
        return 2
    return 1 if any(r["severity"] == "high" for r in results) else 0


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    raise SystemExit(run())

# Changelog

## Unreleased

- Reports DKIM keys left in testing mode.
- `--find-dkim` looks for keys under well-known selectors.
- A pasted web or mail address is reduced to its domain instead of being checked as typed.
- A broken name inside an SPF or DMARC record no longer stops the whole check.
- Reports DMARC report addresses that would silently receive nothing.
- Reports SPF address ranges that are far too wide or not valid.
- `--file` checks a whole list of domains.
- Reports an `include:` or `redirect=` that points to a domain without an SPF record.
- A subdomain now gets the DMARC policy it inherits, including `sp=`, instead of "no DMARC record".
- Redirected output on Windows no longer crashes on names with letters outside its codepage.
- Cutting the output short, as with `| head`, no longer ends in an error.
- Reports a missing MTA-STS policy.
## 0.1.0

- First version.

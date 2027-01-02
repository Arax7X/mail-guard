# mail-guard

Check whether other people can send email as your domain (SPF, DMARC and DKIM).

**Why:** Invoice fraud often starts with an email that only looks like it came from you.

## Install

```sh
pip install git+https://github.com/Arax7X/mail-guard
```

## Use

```sh
mail-guard yourcompany.com
mail-guard yourcompany.com --selector google
mail-guard --file domains.txt
```

## What it does

Checks SPF (missing, doubled, too open, over 10 lookups), DMARC (missing, watch only, subdomains) and DKIM keys for the selectors you name. It also reports address ranges that are far too wide, includes that lead nowhere, DMARC report addresses that would receive nothing, and a missing MTA-STS policy. A subdomain is judged by the DMARC policy it inherits.

A pasted web or mail address works too. The exit code is 1 when something serious is found and 2 when a domain could not be checked; `--json` gives the findings to other programs.

Do not know your DKIM selector? `--find-dkim` tries the usual ones.

## Licence

MIT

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

Checks SPF (missing, doubled, too open, over 10 lookups), DMARC (missing, watch only, subdomains) and DKIM keys for the selectors you name.

## Licence

MIT

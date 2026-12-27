# Bundled data

`disposable_domains.txt` is `disposable_email_blocklist.conf` from
[disposable-email-domains/disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)
at commit `5eb01f8b3f0a3b350f0a6100a70e99347e38e656` (2026-12-26), unchanged. That list is released under
[CC0 1.0](https://github.com/disposable-email-domains/disposable-email-domains/blob/main/LICENSE.txt).

The verifier embeds this file with `go:embed`, so the binary needs no data files at run time.
To update the list, replace this file and commit it.

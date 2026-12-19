# WATERPOT: private preview

Thanks for testing. This is a pre-release build, shared privately with a few people.

## Terms

- **Don't redistribute.** Don't share this code, fork it publicly, or post it
  anywhere. If someone else wants a copy, send them to me.
- **Don't publish anything that identifies WATERPOT.** That means no screenshots
  of the HMI or router page, no banners or scan results tying an IP to this
  project, and no write-ups naming its tells. A honeypot that has been
  fingerprinted publicly is no use to anyone running it.
- **Talk to me before sharing findings.** Attacker data you collect on your own
  sensor is yours. If you write it up, keep the honeypot's identity out of it,
  and give me a heads-up first.
- **Deploy only on infrastructure you control and are allowed to use for
  honeypots.** Check your hosting provider's acceptable-use policy.
- **No warranty.** This is provided as is, for research. You are responsible
  for your own deployment.
- **Report real campaigns.** If you see what looks like a real attack on water
  infrastructure (logic downloads, AOI tampering, IOCs that match CISA
  advisories), report it to CISA at report@cisa.gov.

## Before you deploy

1. Use your own `--sensor-name`. `deploy.sh` runs `tools/persona.py`, which gives
   your sensor its own random station identity. Don't copy another tester's
   `config/site.toml`. Shared values make sensors easy to fingerprint as a set.
2. Pin the Cowrie image in `.env` (`COWRIE_IMAGE=`) to a tag or digest, so
   results from different testers can be compared.
3. Read the "Known tells" section of README.md.

## Feedback

Send bugs, tells you spot, and what attackers did to:
<!-- add your contact (email / Signal / GitHub handle) here -->

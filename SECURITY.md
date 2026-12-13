# Security policy

IDS-Pi watches a whole household's traffic and keeps packets, so reports are taken seriously.

## Reporting a vulnerability

Please don't open a public issue. Use GitHub's private vulnerability reporting: **Security → Report a
vulnerability** on this repository. Only the maintainer sees it. Include what an attacker could do and from where
(your network, the mirrored traffic itself, another web site, the internet), the steps to reproduce, and the
version (`ids-pi version`, or the bottom of the console's sidebar).

You should hear back within a week.

## What counts

- **Getting into the console** without the password (or without Tailscale's identity when that's on), or making a
  signed-in browser do something through another web site.
- **Traffic that attacks the sensor**: packets crossing the mirror that crash, mislead or take over IDS-Pi's own
  programs (the analysis, the evidence store, the console's log reader). Bugs in Suricata or Zeek themselves belong
  to those projects.
- **Reading files the console shouldn't serve** (captures outside the stores, settings, keys) through its pages or
  API.
- **Secrets leaving where they're kept**: the ntfy topic and token, the UniFi key, the Claude key, the console's
  password hash.
- **The setup or update** fetching or running something other than the release it says it is.

## What doesn't

- **People who can already sign in to the Pi** (SSH, a local account): IDS-Pi runs parts as root, and the
  console's loopback port trusts the sensor's own tools. Keep the Pi's accounts to people you trust.
- **What the sensor is designed to store**: it records traffic, including other people's on your network. That's
  its job; protect the Pi and its backups.
- **Rules and threat lists** from third parties (Emerging Threats, abuse.ch, ...): report false positives or bad
  entries to them.

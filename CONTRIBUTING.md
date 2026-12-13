# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Running it on your computer

Nothing here needs a Pi:

```sh
python3 -m pytest tests          # or: python3 -m unittest discover -s tests
python3 console/app.py demo      # the console with made-up data on http://127.0.0.1:8100
```

The tests use synthetic Zeek, Suricata and UniFi data in throwaway folders and touch nothing on the system. They
run on Linux, macOS and Windows with Python 3.11 or newer; scikit-learn is optional.

## Ground rules

- **Standard-library Python** for everything that runs on the sensor (Debian's packages for the rest: maxminddb,
  scikit-learn, numpy). The one exception is the `anthropic` package for Explain, in the console's own venv.
- **Every site detail comes from `site.json`** through `lib/ids_site.py`: no address, network, path or URL in the
  code.
- **Examples use made-up values only**: private ranges like `192.168.1.0/24` for home networks, the documentation
  ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) for internet addresses, and MACs starting `02:00:00`.
  Never paste a real network's addresses, device names or captures into an issue, a test or a commit.
- **A new detection comes with a test** that feeds it synthetic logs, including a case that must *not* fire.
- **Fewer false alarms beat more alarms.** If a check fires on ordinary home traffic, it needs a way to tell the
  difference before it reaches anyone's phone.
- **Plain language** in everything a user reads: say what happened and what to do, not the internal name.
- Keep `docs/` and the console's Help page in step with what changed, and add a line to `CHANGELOG.md`.

## Changing the console

`console/static/app.js` has no build step and no dependencies. `node --check console/static/app.js` catches syntax
errors, and the demo shows the result. Screenshots in `docs/screenshots/` are taken from the demo.

## Shell scripts

`bash -n` and `shellcheck --severity=error` run in CI on the installer and the helper scripts.

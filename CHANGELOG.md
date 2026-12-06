# Changes

## 0.5.0 (2026-12-06)

First public version. Summary of what exists :

- Per-update judgement from watched ranges (REG / Whitelist), RPKI (Haetae),
  IRR (RIR, RADB, NTTCOM dumps parsed by hijackwatch), BGP history; level and
  evidence for every case (docs/rules.md, docs/score.md).
- ASPA verification of the AS_PATH (shown, not scored).
- Web UI (Korean / English) and JSON API; optional login with roles, TOTP and
  Bearer tokens; MySQL / MariaDB history, watch-list editing, incidents.
- Mail : alerts per category, daily summary, mail to the involved ASes.
- Zero-downtime upgrade on `SIGUSR2` (`tools/upgrade.sh`).
- Documentation : docs/install.md, docs/config.md, docs/inputs.md; introduction slides (docs/hijackwatch_en.pdf, docs/hijackwatch_ko.pdf).

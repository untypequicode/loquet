## Agent skills

### Issue tracker

Issues and specs live in GitHub Issues on `untypequicode/loquet`, via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.

### Documentation publique

Le site est dans `site/`. Tout changement visible par un utilisateur (commande, option, message, limite) met à jour ses pages et `nix/tests/docs.nix` dans la même PR. Voir `site/CLAUDE.md`.

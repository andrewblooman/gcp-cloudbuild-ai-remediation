<!-- cve-remediation:$marker -->
## Security remediation

**Ticket:** $ticket
**Image:** `$image`
**Built from:** $built_from
**Fix applied to:** `$head`

$stale_note

| Advisory | Package | Installed | Fixed in | Result | Notes |
| --- | --- | --- | --- | --- | --- |
$rows

### Files changed
$files

### Lockfiles
$lockfiles

### Model notes
> [!NOTE]
> Written by the model and not verified. The rescan in CI is what confirms a fix.

$summary

**How to test:** $test_notes

### Reviewer checklist
- [ ] Only image references and version numbers changed (the bot enforces this; anything else is a bug)
- [ ] No new packages, registries, scripts or `RUN` steps
- [ ] Lockfiles listed above as needing regeneration have been regenerated
- [ ] The build and tests pass on an unprivileged trigger
- [ ] A rescan of the new image no longer reports the fixed CVEs

<sub>Raised by cve-remediation-bot · model cost $$$cost over $turns turns</sub>

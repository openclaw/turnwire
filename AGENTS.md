# Repository Instructions

## Temporary checkouts and guest images

- Create each temporary checkout, guest image, or qualification tree under one task-owned root from `mktemp -d`, named `<repo>-<purpose>.XXXXXX`.
- Delete a root as soon as its result is recorded and no queued run, publisher, or resume step still names it. Record the result, not the tree.
- If you must keep a root, record its path and its consumer in the campaign state. Delete it when that consumer finishes.
- Before you create a tree or guest larger than about 5 GB, check free space on that volume. If free space would fall below 50 GB, first delete your own finished roots. If that is not enough, stop and report.
- Measure reclaimed space with `df` before and after. `du` overcounts APFS clones.

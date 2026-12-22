### Testing
- Added replay-path oracles that check parsers fail visibly: non-empty output in another shape must not read as healthy when nothing was extracted, a truncated output must never look better than the full one, and verdict-neutral format rewrites must not change the verdict silently. Includes a fuzz target and planted-parser red proofs.

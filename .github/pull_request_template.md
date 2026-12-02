## Summary

Brief description of what this PR does and why.

## Changes

- Change 1
- Change 2

## Testing

Describe how you tested these changes.

```bash
uv sync --locked
uv run --no-sync pytest -q
cargo test --no-default-features --features full,python
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Docs

- [ ] `README.md` and `docs/` updated to match any behavior or API change in this PR.

## Related Issues

Fixes #123

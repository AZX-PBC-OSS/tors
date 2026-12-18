# Release notes for the indexing service

The indexing service now keeps fenced samples and tables intact while
carrying the heading path with each chunk. Short paragraphs still pack
greedily so headings travel with their opening prose.

## Configuration

Set the budget and overlap explicitly:

```toml
max_chars = 512
overlap = 48
```

| Setting | Default | Notes |
| --- | --- | --- |
| max_chars | 512 | codepoints per chunk |
| overlap | 0 | word-aligned within a section |

### Escaped content

Inline markup such as *emphasis*, `code`, and a literal pipe \| stay raw
in the heading path and in chunk slices.

## Rollout

Paragraph one has enough words to wrap across several sentences. It should
split at sentence boundaries first, then at word boundaries when a sentence
is too long, and finally at grapheme clusters for a single oversized token.

| Check | Owner | Status |
| --- | --- | --- |
| Health probe | Platform | Ready |
| Rollback plan | Release | Ready |

## Rollout

The repeated heading starts a new section with its own overlap context.

```sh
echo "done"
```

# Malformed pipe table shapes

Column count mismatch stays prose:

| a | b |
| --- |
| 1 | 2 |

A non-delimiter cell stays prose:

| a | b |
| --- | x |
| 1 | 2 |

No outer pipe is prose:

a
---
b

Four-space indentation is not a top-level table:

    | a | b |
    | --- | --- |
    | 1 | 2 |

Escaped pipe mismatch stays prose:

| a \| b |
| --- | --- |

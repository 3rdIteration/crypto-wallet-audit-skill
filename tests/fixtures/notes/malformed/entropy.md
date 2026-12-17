# Malformed fixture — parser edge cases only

## Pipes in backticks
| id | note |
|---|---|
| S-01 | `a|b` is one cell |

## Missing trailing pipe
| id | note
|---|---|
| S-02 | tolerated

## Missing delimiter row
| id | note |
| S-03 | broken |

## Nested fences
````markdown
```json
{"inner": true}
```
| not | a | real | table |
````

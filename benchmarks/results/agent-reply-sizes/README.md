# Tool definitions a client loads at connect

What `tools/list` sends to an MCP client, per `--tools` selection, as JSON bytes (the tool array serialized without spaces) and tool count, with the server instructions from `initialize`. These are the figures in [Running under a host application](../../../docs/quickstart-agents.md#running-under-a-host-application).

| Selection | Tools | Tool definitions (bytes) | Instructions (bytes) |
| --- | ---: | ---: | ---: |
| `compact` | 22 | 32,254 | 1,907 |
| `core` | 36 | 114,005 | 5,008 |
| `all` (default) | 171 | 344,531 | 5,008 |
| `compact --allow-path-open` | 22 | 33,983 | 2,149 |
| `core --allow-path-open` | 36 | 117,099 | 5,250 |
| `all --allow-path-open` | 171 | 359,091 | 5,250 |

Conditions: a debug build of `zword-mcp` from the commit that adds this folder (0.2.4 release candidate), Windows 11, a new empty store and import root, `--no-local-session`. The definitions do not depend on the store, the platform or the build profile.

`drive.py` starts the server over stdio, sends `initialize` and `tools/list`, then the given tool calls (repeating one that answers `preparing`), and prints one JSON document with the byte counts and each call's result text. The `tools-*.json` files are its output. To reproduce:

```text
python drive.py /path/to/zword-mcp /new/store /new/import-root compact '[]' > tools-compact.json
python drive.py /path/to/zword-mcp /new/store /new/import-root compact '[]' '["--allow-path-open"]' > tools-compact-path-open.json
```

The fifth argument is a JSON list of `[tool, arguments]` calls; the optional sixth is a JSON list of more server arguments.

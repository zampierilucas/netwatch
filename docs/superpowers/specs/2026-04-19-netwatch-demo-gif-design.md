# netwatch demo GIF — design

Date: 2026-04-19
Status: Draft → pending user approval

## Problem

The README describes netwatch but has no visual. A terminal GIF makes the
"what does this actually look like?" question answerable at a glance. Recording
against the author's real network would leak hostnames, MACs, and device
fingerprints — so the recording needs to run against scripted, synthetic data
that is still visually representative.

## Solution

Add a `--demo` flag to netwatch that runs the existing UI against a scripted
timeline of fake devices. Record it with VHS (`charmbracelet/vhs`) into
`assets/demo.gif` and embed the GIF at the top of `README.md`. Commit both the
`.tape` script and the rendered `.gif` so anyone can regenerate it with a
single `vhs demo.tape` invocation.

## Non-goals

- No general-purpose mock/replay framework. The demo is a single hardcoded
  timeline.
- No network namespaces, containers, or veth peers.
- No changes to discovery, port scanning, hostname resolution, or UI rendering.

## Code changes

### `--demo` flag

Add to `main()` in `netwatch.py`:

```python
parser.add_argument("--demo", action="store_true",
                    help="Run with scripted fake devices (no root, no network)")
```

When `args.demo` is set:

- Skip the `os.geteuid() != 0` root warning.
- Do **not** start `latency_loop`, `passive_arp_loop`, or `scan_subnet_loop`.
- Start a single `demo_loop(stop_event)` thread instead.
- Set `subnets = ["192.168.42.0/24 (demo)"]` for the title bar.
- The existing `Live` render loop and `r`/`q` key handling are unchanged.

### `demo_loop`

Lives at the bottom of `netwatch.py` under a `# --- demo mode ---` comment
(single-file; no new module). Mutates the existing `devices` dict and
`messages` list under the existing `lock`. Uses the same field names that
`build_display` reads (`mac`, `vendor`, `hostname`, `ports`, `port_list`,
`scanning`, `new`, `latency_ms`, `online`, `os`, `last_seen`, `hits`).

Approximate timeline (wall-clock seconds from start):

| t (s) | Event |
|------:|-------|
| 0 | (empty table) |
| 2 | `192.168.42.1` router appears, ports `scanning...`, OS `scanning...` |
| 3 | Router resolves: hostname `router`, OS `Linux 5.x`, ports `80, 443, 53` |
| 4 | `192.168.42.23` raspberrypi appears |
| 6 | Pi resolves: ports `22`, OS `Linux 5.x (Raspbian)` |
| 7 | `192.168.42.87` pixel-phone appears |
| 9 | `192.168.42.10` nas appears, resolves to ports `22, 80, 445, 139` |
| 11 | `192.168.42.55` printer appears, ports `631, 9100` |
| 13 | `192.168.42.42` desktop appears, ports `22, 5900` |
| 15 | pixel-phone goes offline (`online=False`, `-` marker) |
| 17 | pixel-phone comes BACK (emits a `[BACK:]` message) |
| 20+ | loop keeps updating latencies until `stop_event` is set |

Latency values for each online device are updated every ~1s using
`random.gauss(base, jitter)` with per-device `base` so the numbers jitter
naturally. The rainbow title animation, MAC-hash coloring, and OS marquee all
work for free because the demo writes into the same data structures the
renderer reads from.

Synthetic MACs use the locally-administered prefix `02:` (RFC 5342) so they
are clearly not real OUIs:

```
02:42:ac:11:00:01  router        (vendor: "Demo Router Co")
02:b8:27:eb:12:34  raspberrypi   (vendor: "Raspberry Pi Foundation")
02:1a:11:f0:55:66  pixel-phone   (vendor: "Google Inc.")
02:00:af:aa:10:10  nas           (vendor: "Synology Inc.")
02:00:85:11:bb:22  printer       (vendor: "Brother Industries")
02:00:de:ad:be:ef  desktop       (vendor: "ASUSTek Computer")
```

Estimated size: ~80 LOC added to `netwatch.py`. No new files.

## VHS tape

File: `demo.tape` at repo root.

```
Output assets/demo.gif
Set FontSize 14
Set Width 1400
Set Height 720
Set Theme "Catppuccin Mocha"
Set TypingSpeed 50ms
Set PlaybackSpeed 1.0

Type "netwatch --demo"
Sleep 500ms
Enter
Sleep 22s
Type "q"
Sleep 500ms
```

Regeneration: `vhs demo.tape`. Expected GIF size: 4–6 MB.

## README changes

1. After the one-line tagline (line 3), insert:
   ```markdown
   ![netwatch demo](assets/demo.gif)
   ```
2. Under the `## Usage` block, add an example:
   ```markdown
   # see a scripted demo without root or real network
   netwatch --demo
   ```

## Testing

- Add one subprocess test to `test_netwatch.py`: spawn `python netwatch.py
  --demo`, sleep 3 s, send `q`, assert exit code 0 and that the captured
  stdout contains at least two of the demo hostnames (`router`,
  `raspberrypi`).
- Manual verification: run `vhs demo.tape`, open the GIF, confirm it shows
  the timeline with devices appearing and the offline/back transition.

## Files touched

- `netwatch.py` — add `--demo` flag + `demo_loop` (~80 LOC).
- `test_netwatch.py` — one new subprocess test.
- `demo.tape` — new, repo root.
- `assets/demo.gif` — new, generated, committed.
- `README.md` — insert image reference and one usage example.

## Risks / open questions

- VHS GIF size: if `assets/demo.gif` exceeds ~8 MB we will shorten the
  timeline or lower `FontSize` / resolution before committing.
- Terminal theme: "Catppuccin Mocha" is a safe default but can change during
  review without impacting the design.

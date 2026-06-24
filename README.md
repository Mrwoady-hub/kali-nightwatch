# Kali Nightwatch

Local-first machine and network dashboard for Kali and other Linux desktops.

Nightwatch is a zero-dependency monitor that turns common local commands into a live dashboard and terminal view. It is meant for operators who want quick visibility without shipping data to a cloud service.

What it gives you:

- interfaces and addresses
- neighbor cache entries
- routes and default gateway
- listening sockets
- suspicious-port watchlist
- threat score and operator notes
- recent change tracking between snapshots
- persisted event log across restarts
- graphical and terminal-style views

Quick start:

```bash
git clone https://github.com/Mrwoady-hub/kali-nightwatch.git
cd kali-nightwatch
./nightwatch
```

Then open one of these:

```text
http://127.0.0.1:8420
http://127.0.0.1:8420/text
```

Alternative launch:

```bash
python3 server.py --host 127.0.0.1 --port 8420
```

Run tests:

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```

Or use:

```bash
make test
make check
make run
```

Export a point-in-time snapshot:

```text
http://127.0.0.1:8420/api/snapshot.json
```

Project layout:

- `server.py`: local HTTP server and data collection
- `nightwatch`: small launcher script
- `Makefile`: run, test, and check shortcuts
- `static/`: graphical and text-mode frontends
- `nightwatch-events.jsonl`: rolling persisted event log

Release notes:

- current version: `0.1.0`
- license: MIT
- changelog: `CHANGELOG.md`

Notes:

- everything stays local
- it uses only Python's standard library
- some commands may show less data if your session lacks permission
- recent events are persisted in `nightwatch-events.jsonl` in the project directory
- the event log is trimmed automatically to keep the project directory small

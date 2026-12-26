# Drop folder

Files deposited in a directory can become reports without anyone opening the web
interface. The service is off by default: nothing starts it unless you ask for it.

## Start it

With Docker Compose, give the folder to the container user, then name the extra file:

```bash
mkdir -p /srv/cti-inbox && sudo chown 1001:1001 /srv/cti-inbox
export CTI_INBOX_DIR=/srv/cti-inbox CTI_INBOX_USER=nightly-import
docker compose -f compose.yaml -f compose.inbox.yaml up -d
```

On a host install, next to `python run_api.py` and with the same `.env`:

```bash
python -m api.inbox --dir /srv/cti-inbox --user nightly-import
```

`--user` names the account the reports belong to. It is required when `AUTH_MODE` is not
`off`, and the account needs the role `analyst` or `admin`. If the account is disabled
later, new files wait in `incoming/`.

| Option | Default | Meaning |
|---|---|---|
| `--tlp` | the installation's (`STIX_TLP`) | marking of a file without a `.tlp` file |
| `--mode` | `atomic_rename` | how a producer says that a file is complete |
| `--poll` | 10 | seconds between two passes |
| `--stale` | 300 | seconds after which the file of a stopped process is given back |
| `--once` | | one pass, then exit |

The service only creates the reports: a worker must run to analyse them, as for an upload.
It needs Linux, or WSL. Several services may watch one folder if they share its file locks,
so on one machine. Every sub-folder must be on the same filesystem.

## Deposit a file

- `atomic_rename`: write under another name (`.report.pdf.tmp`), then rename it into
  `incoming/`. A name that ends with `.part`, `.tmp`, `.uploading` or `.inprogress`, or
  starts with a dot, is left alone.
- `ready_marker`: write `report.pdf`, then create an empty `report.pdf.ready`.

To mark one file, write `report.pdf.tlp` (for example `TLP:RED`) **before** the file itself, or
before `report.pdf.ready`: written later, it comes too late and the default marking applies.
There is no PAP marking and no STIX baseline here: use the interface or the API for those.

Anyone who can write in `incoming/` can create reports in the name of the account. Restrict
the folder accordingly.

## What becomes of a file

| Outcome | Where the file is | Report |
|---|---|---|
| accepted | `done/` | created, in the queue |
| same content as an earlier report, from the folder or not | `rejected/`, with the id of that report in `.reason.json` | none |
| format, size, name or marking refused | `rejected/`, with the reason in `.reason.json` | none |
| queue full, database or disk not available | `incoming/`, tried again at each pass | none yet |

The formats and the size limit are those of an upload. `done/` and `rejected/` are never
emptied by CTIParsor.

A report deleted from the application is not created again by the same file: import it from
the interface.

## If the service stops

A file is taken by a rename, after a journal is written in `processing/`. A process stopped at
any point leaves the file in one of the folders; it is given back after `--stale` seconds. The
file of a service that is only slow is left to it. The
id of a report is computed from the content of its file, so a second try finds the report of
the first instead of creating another. If `state/` is lost, a file already imported goes to
`done/`, and its receipt names the existing report.

`tests/test_inbox_jobs.py` stops the service before and after each of its writes, in both
modes, and checks that one report exists each time and that no file is lost. It simulates a
stopped process, not a power failure.

The details of the folder are in [the inbox contract](eval/inbox-drop-693.md).

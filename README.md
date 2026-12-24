# Linux Auditor

A small command-line tool that looks for Linux misconfigurations commonly abused for **privilege escalation** and **persistence**. It only reads the system and never changes anything.

Built as a learning project to practice Linux permissions, Python and detection logic. It uses only Python's standard library.

## Checks

| Check | Why it matters |
|---|---|
| World-writable files | Any user can modify them. If root runs one, that user's code runs as root |
| SUID files | They run with the owner's privileges. Flagged by risky name (`DANGEROUS`) or by being outside `/usr/bin` and `/usr/lib` (`UNUSUAL LOCATION`) |
| Hidden root accounts | Any account with UID 0 is root, whatever its name |
| SSH server settings | Root login, password login and empty passwords explicitly enabled in `sshd_config` |

## Usage

Requires Linux (or WSL) and Python 3.

```bash
python3 auditor.py                    # scan the whole system
python3 auditor.py -f /home           # scan one folder
python3 auditor.py --only-suid        # SUID files only
python3 auditor.py --only-writable    # world-writable files only
```

The hidden root and SSH checks always read the system files, regardless of `-f`. They are skipped when an `--only-...` flag is used.

Example output on a machine with a test file in the home folder:

```text
World-writable files found:
/home/user/test.sh

SUID files found:
/home/user/suid_test (UNUSUAL LOCATION)

No hidden root accounts found.

SSH server config not found or not readable, skipped.
```

## Tests

```bash
sudo apt install python3-pytest
python3 -m pytest
```

The tests use temporary files, so they never touch the real system configuration.

## Known limitations

- `/proc`, `/sys`, `/dev`, `/run` and `/mnt` are not scanned.
- Files and folders the current user cannot read are skipped silently. Run with `sudo` for full coverage.
- A SUID file placed in `/usr/bin` or `/usr/lib` under an unknown name is listed but not flagged.
- Only the main `sshd_config` is read, not `sshd_config.d/` or `Match` logic. Settings left at their defaults are not reported.
- World-writable folders are not reported, only files.

## Responsible use

Run it only on systems you own or have permission to audit.

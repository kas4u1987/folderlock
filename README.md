# FolderLock

Hide and lock files/folders on Windows — better than the hidden attribute, with
password-gated lock/unlock. A zero-dependency CLI built on two NTFS mechanisms:

1. **A Deny ACE** that blocks read access to the item and everything inside it
   (Explorer shows "Access denied" instead of the contents), and
2. **Hidden + System attributes**, so the item stays invisible even with
   *Show hidden files* enabled (only *Show protected operating system files*
   reveals it).

The password does not encrypt anything — it gates FolderLock's own commands
(lock/unlock/passwd). Contents stay plaintext on disk. See
[Security model](#security-model) for what that means in practice.

## Requirements

- Windows 10/11 with NTFS volumes (the lock is an NTFS ACL feature; FAT32/exFAT
  USB sticks have no ACLs to deny).
- No runtime dependencies. Build from source: .NET 10 SDK.
  Use the published single-file exe: nothing needed.

## Install

It's a single self-contained exe — no installer, no .NET runtime needed on the
target machine:

1. Copy `folderlock.exe` from the publish folder (or from a GitHub release) to
   a permanent location, e.g. `%LOCALAPPDATA%\Programs\folderlock\`.
2. Add that folder to your user PATH (Settings → "Edit the environment
   variables"), or drop the exe into a folder that is already on your PATH.
3. Open a **new** terminal (already-open ones won't see the PATH change) and
   run `folderlock --version`.

To uninstall: delete the folder and remove the PATH entry. The index at
`%APPDATA%\FolderLock` can be deleted separately — it only tracks items
FolderLock knows about; it never touches their contents.

## Building

```
dotnet build src/FolderLock -c Release
dotnet test
```

Single-file self-contained publish (no .NET runtime needed on the target):

```
dotnet publish src/FolderLock -c Release -r win-x64 --self-contained -p:PublishSingleFile=true
```

The exe lands in `src/FolderLock/bin/Release/net10.0/win-x64/publish/folderlock.exe`.

## Usage

```
folderlock <command> [paths...] [options]
```

### Hiding (no password)

| Command | Effect |
| --- | --- |
| `hide <path...> [--recursive]` | Set Hidden+System attributes and record the item in the index so `list` can show it. |
| `unhide <path...> [--recursive]` | Clear them again. A hidden-only item is forgotten by the index once it is visible again. |

### Locking (password-gated)

| Command | Effect |
| --- | --- |
| `lock <path>` | Deny read access to the item and its whole tree + Hidden+System. Sets the password on first use. |
| `unlock <path>` | Remove the deny (propagates to the whole tree) and restore the original attributes. |

`lock` options: `--password <pw>`, `--password-stdin`, `--everyone` (deny all
local users instead of just the current user), `--force` (re-lock, replacing
the password).

`unlock` options: `--password <pw>`, `--password-stdin`, `--fast` (skip the
descendant sweep — faster on huge trees), `--force` (unlock without checking
the password).

### Management

| Command | Effect |
| --- | --- |
| `list [--json]` | List items FolderLock tracks (locked and hidden). |
| `status <path> [--json]` | Index + live state of one item (deny ACE present? attributes?). |
| `passwd <path>` | Set or change the password (`--old-password`, `--force`). |
| `master set` / `master clear` / `master status` | The serve-wide key: one password that opens **every** item in `serve` (same password sources as `passwd`). |
| `recover <path>` | Restore access **without** a working password or index entry. |
| `remove <path>` | Forget the index entry (does not change the item itself). |

### Serving (browse/play from a browser)

| Command | Effect |
| --- | --- |
| `serve [--port N] [--bind P] [--session-hours N] [--strip] [--open]` | HTTP server over the index. Each item opens behind its own FolderLock password (verified against the index verifier), or the master password if one is set. |

Locked items are read via **backup semantics** (`SeBackupPrivilege` +
`FILE_FLAG_BACKUP_SEMANTICS`): the deny ACEs never move, so an item stays
locked on disk while it is being served. If the process cannot enable the
privilege, `serve` falls back to stripping the ACEs per session — they return
on log out, the "Re-lock now" button, session expiry or server shutdown
(`--strip` forces this mode). If the server is killed without a clean
shutdown, items can be left stripped; the next `serve` start re-applies the
deny ACEs to everything the index still marks as locked.

- Bind `+` (all interfaces) by default so the server is reachable over
  Tailscale at `http://<tailscale-ip>:<port>/` — plain HTTP is fine there,
  the WireGuard hop is already encrypted. Non-localhost binds need a one-time
  HTTP.sys reservation (admin):
  `netsh http add urlacl url=http://+:8899/ user=DOMAIN\username`.
- Video/audio play inline with seeking (HTTP Range requests); images, text
  and PDFs render in the browser; anything else downloads (`?dl=1` forces
  download). The login form has a **show/hide** toggle next to the password
  field.
- **Thumbnails** in directory listings: images are scaled to a 320px JPEG
  with GDI+ and cached under `%LOCALAPPDATA%\FolderLock\thumbs` (`?thumb=1`
  on any file URL); videos use the first frame via `ffmpeg` when one is found
  (PATH, then ComfyUI's imageio-ffmpeg bundle) and otherwise fall back to a
  browser-rendered `<video preload="metadata">` poster.
- **Master password** (`folderlock master set`): one password that opens every
  item in the browser, in addition to each item's own password. Logging in
  with it creates a *master session* — the landing page then opens all items
  directly. It is stored in the index like any password (PBKDF2) and is picked
  up by a running server without a restart.
- **Autostart**: a logon task (`FolderLockServe`) runs
  `C:\Users\con_k\scripts\run_folderlock_serve.ps1`, which relaunches
  `folderlock serve --port 9095 --bind 127.0.0.1` (logs:
  `C:\Users\con_k\folderlock_serve.{log,err}`). The tailscaled side
  (`tailscale serve --bg --https=9443 http://127.0.0.1:9095`) persists on its
  own across reboots.
- Combined with `tailscale serve`: bind FolderLock to `127.0.0.1` (not
  `localhost` — HTTP.sys then grabs the wildcard `::` port and blocks
  tailscaled's bind), and give the proxy its own HTTPS port:
  `folderlock serve --bind 127.0.0.1 --port 9095` then
  `tailscale serve --bg --https=9443 http://127.0.0.1:9095` →
  `https://<machine>.<tailnet>.ts.net:9443/`.

Global: `--verbose` (debug output/stack traces), `-h/--help`, `--version`.

### Password sources (priority order)

1. `--password <pw>` — convenient, but visible in process lists (`Get-Process`,
   Task Manager) while the command runs.
2. `--password-stdin` — read the first line of stdin (script-friendly).
3. `FOLDERLOCK_PASSWORD` environment variable (`passwd` also accepts
   `FOLDERLOCK_OLD_PASSWORD` for the current password).
4. Interactive masked prompt (asks for a re-type when *setting* a new password).

### Exit codes

`0` success · `1` error (wrong password, missing path, …) · `2` usage error.

## Examples

```
folderlock lock D:\Projects\secret --password-stdin
echo hunter2 | folderlock unlock D:\Projects\secret --password-stdin
folderlock hide C:\Users\con_k\notes --recursive
folderlock list
folderlock serve --open        # browse/play locked items in a browser
folderlock master set          # one password for every item in serve
folderlock status D:\Projects\secret --json
folderlock recover E:\data          # forgot the password? see below
```

## How it works

`lock` adds one Deny ACE to the item:

- **Mask `0xA9`** = ReadData/ListDirectory + ReadEA + Execute/Traverse +
  ReadAttributes. Reading a file, listing a folder, or traversing *through* the
  locked folder is denied — Explorer and most tools report "Access denied".
- **Inheritable** (ContainerInherit + ObjectInherit), so Windows propagates the
  deny to the entire tree as part of the same write. Removing it on unlock
  propagates the removal the same way.
- **Deliberately not denied:** WriteData, AppendData, WriteEA, WriteAttributes,
  DELETE, DELETE_CHILD, WRITE_DAC, READ_CONTROL. The item stays restorable:
  FolderLock can always read and rewrite the security descriptor, so unlock and
  recover never deadlock — even while the item is fully locked.

The item also gets Hidden+System attributes; the pre-lock attribute mask is
stored in the index and restored exactly on unlock.

**The sweep.** Descendants whose DACL is *protected* (inheritance disabled —
some backup/encryption tools do this) do not receive propagation updates, so
they can keep a stale inherited deny after unlock. A normal `unlock` therefore
sweeps the tree and cleans those descriptors (reparse points are not followed).
`--fast` skips the sweep; a later `recover` cleans up leftovers.

**The index.** `%APPDATA%\FolderLock\index.json` (override with the
`FOLDERLOCK_INDEX` environment variable) records each item FolderLock knows
about: path, type, lock state, hidden state, denied SID, original attributes,
and a PBKDF2 password verifier (HMAC-SHA256, 600 000 iterations, 16-byte salt,
32-byte key — OWASP 2023 guidance). `hide` records an item there too, so
`list` shows hidden items and `unhide` can find them again. The password
itself is never stored. Writes are atomic; a corrupt index is moved aside as
`index.json.corrupt-<timestamp>` and a fresh one starts.

## Security model

**What the lock does:**

- Denies read access to the item and its contents for the chosen principal
  (default: the current user; `--everyone` adds all local users).
- Hides the item from Explorer's default view.
- Gates FolderLock's commands behind the password.

**What it does not do — read this part:**

- **No encryption.** Contents stay plaintext on disk. Copy the folder with a
  tool that bypasses ACLs (e.g. an elevated process, or a backup agent) and the
  data goes with it.
- **Same-user bypass.** Any process running as you can remove the deny ACE
  itself (`icacls`, PowerShell, any API) — WRITE_DAC was deliberately not
  denied so FolderLock could always unlock. The lock keeps out *readers*, not
  *writers with control*. This is inherent to not encrypting.
- **Admins can always take ownership** and rewrite ACLs.
- **Not a DRM boundary.** Someone with physical/disk access can read the NTFS
  records directly.
- **OneDrive/sync caveat:** a locked folder inside a synced location may be
  re-uploaded or de-duplicated by the sync client depending on how it reads the
  tree; test before relying on it for sync exclusions.
- **Denied ≠ gone.** The item still exists; `dir /a` on the parent, the index,
  and `status` can reveal it.

**Forgot the password?** `folderlock recover <path>` restores access without
it — and even without the index entry: it removes FolderLock-style deny ACEs
(Deny, current user or Everyone, mask within `0xA9`) from the item and its
descendants. Attributes are left as-is (use `unhide` afterwards).

## Limitations

- Windows-only, NTFS-only.
- Items under protected locations (e.g. `C:\Program Files`) usually need an
  elevated prompt to rewrite their ACLs.
- Very large trees make the unlock sweep slow — use `--fast` if you know no
  protected ACLs are inside, or let a later `recover` clean up.

## Tests

```
dotnet test
```

106 xUnit tests cover the password hasher, masked-prompt key capture (shift/capslock
characters), index persistence/corruption
recovery, ACL apply/remove/propagation/protected-child sweep/reparse points,
the CLI parser, the serve web server (auth gate, master password, thumbnails,
directory browsing, file serving with Range, path-traversal blocking, ACE
strip/re-lock lifecycle), and end-to-end engine flows (lock/unlock/hide/unhide
tracking, recover/remove, wrong passwords, moved items, `--everyone`, file
locking).

## Smoke test

`scripts/smoke-test.ps1` exercises full cycles against an isolated index and a
scratch directory — useful after building or publishing:

```
pwsh scripts/smoke-test.ps1 -ExePath src\FolderLock\bin\Debug\net10.0\folderlock.exe
```
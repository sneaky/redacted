# redacted

Hides secrets, email addresses, public IPs, MAC addresses and disk serial numbers in terminal output, so it's safer to paste into an AI chat, a ticket or a forum.

It runs entirely on your machine. It makes no network connections and only runs `pbcopy` and `osascript`.

**It's a safety net, not a guarantee.** Always read the result before you share it.

## What you need

- macOS and Perl, using only modules that come with Perl
- [Ghostty](https://ghostty.org) 1.4 or later, only for capturing the whole terminal. Older versions can't look up which window a command is running in. Piping works in any terminal.

On Linux, only piping with `-o file` works, because there's no `pbcopy`.

## Test it first

The tests use fake secrets and stand-ins for the clipboard and Ghostty, so nothing real is touched:

```
perl redacted_test.pl redacted.pl
```

There should be no lines starting with `not ok`.

To check it against the real Ghostty as well, run this in a new Ghostty window. It takes about two minutes, uses your clipboard, fills the window's scrollback and opens a second window, so don't type or click until it finishes:

```
perl redacted_live_test.pl ./redacted.pl
```

Every line should say `PASS`.

## Install

```
mkdir -p ~/.local/bin ~/.config/redacted
cat redacted.pl > ~/.local/bin/redacted
chmod +x ~/.local/bin/redacted
```

If `~/.local/bin` isn't in your path, add this to `~/.zprofile` and open a new terminal:

```
export PATH="$HOME/.local/bin:$PATH"
```

## Use

| Command | Result |
|---|---|
| `some-command 2>&1 \| redacted` | Cleaned output on the clipboard |
| `some-command 2>&1 \| redacted -o out.txt` | Cleaned output in a new file |
| `redacted` | The whole Ghostty terminal, including scrollback, on the clipboard |
| `redacted -o out.txt` | The same, in a new file |

- Add `-f` to replace an existing file.
- Include `2>&1`, or error messages skip the pipe.
- To capture only what comes next, press Cmd+K **twice** first, or [fix Cmd+K](#fix-cmdk) so once is enough.
- macOS may ask for permission to control Ghostty the first time.

Example:

```
$ echo "8.8.8.8 to 10.20.20.10 password=hunter2" | redacted
$ pbpaste
<public-ip> to 10.20.20.10 password=<secret>
```

## Which terminals work

| | Ghostty 1.4+ | Other Mac terminals |
|---|---|---|
| Piping a command into `redacted` | Yes | Yes |
| Running `redacted` alone to capture everything | Yes | Not yet |

In other terminals, select everything, copy it, then clean what's on the clipboard:

```
pbpaste | redacted
```

Don't paste anywhere until you've run it. Until then, the clipboard still holds the raw text.

Whole-terminal capture also doesn't work inside tmux, GNU Screen, Zellij or an SSH session. For SSH, type `exit` first, then run `redacted` on your Mac. The session's output is still in the scrollback.

## Fix Cmd+K

On Ghostty 1.4, pressing Cmd+K at a prompt deletes the old scrollback, but then moves whatever was still on screen into it. The window looks empty, and `redacted` still captures that text.

A second press removes it. To make one press do both, add this to `~/.config/ghostty/config`, then reload it with Cmd+Shift+, (comma):

```
keybind = performable:super+k=clear_screen
keybind = chain=clear_screen
```

**This misses one thing.** Text you've typed but not run when you press Cmd+K is still captured, even if you delete it afterward. Press Ctrl+U to delete it first, then Cmd+K.

## Your own labels (optional)

Put them in `~/.config/redacted/rules`, one per line:

```
203.0.113.10 => my-server
some-account-id => account
keep example.com
keep *.example.com
```

The first two replace exact text with a label. `keep example.com` stops `user@example.com` from being hidden as an email. `keep *.example.com` does the same for `user@host.example.com`. Neither covers the other, so add both if you want both. Endings such as `*.com` and `*.co.uk` are refused.

This file holds the real values you're hiding, so **don't share it**. Run `chmod 600` on it. A line the script can't read stops it on purpose, because skipping it would leak that value.

## What it hides

- Private keys, passwords, API keys, cookies and tokens, by label (`password=...`) or by known shape
- Credentials in URLs, common config formats, Kubernetes Secrets and SQL, and the keys private torrent trackers put in links
- Passwords typed into common commands, such as `docker login -p`, `mysql -p`, `ldapsearch -w`, `redis-cli -a` and `nxc -p`
- Password hashes, including qBittorrent's, Windows `LM:NT` pairs, NetNTLM and Kerberos
- Keys and tokens from Wazuh, CrowdSec, Proxmox, OPNsense, Grafana and Forgejo, in the formats those programs print
- Private keys stored as base64. A certificate stored that way on its own is kept, but one encoded together with a private key is hidden with it.
- One-time code seeds, recovery codes, and BitLocker and FileVault recovery keys
- Email addresses, and public IPv4 and IPv6 addresses
- MAC addresses in every common notation, and inside IPv6 addresses built from one
- Disk serial numbers and WWNs, by label, in `lsblk` tables, in `smartd` logs and in `/dev/disk/by-id` names. A by-id name doesn't show where the serial number starts, so everything after the first word of the model is hidden, unless the text also shows the serial number on its own.

MACs, serial numbers and WWNs are numbered, so you can still tell devices apart:

```
$ echo "a 00:00:5e:00:53:01, b 00:00:5e:00:53:02, a again 0000.5e00.5301" | redacted
$ pbpaste
a <mac-1>, b <mac-2>, a again <mac-1>
```

**The numbers start at 1 on every run.** `<mac-1>` in two results can be two different devices. To compare devices across commands, clean the output in one go: `ssh server 'ip link; ip neigh' 2>&1 | redacted`.

## What it keeps

- Private IPs, hostnames, usernames and file paths
- Public keys, certificates and fingerprints
- Broadcast and all-zero MAC addresses
- UUIDs, which you need to match disks and VMs. A few kinds of ID are based on a MAC and still show it, such as version 1 UUIDs. Put those in your rules file if they matter to you.

## What it misses

- Secrets with nothing to identify them, such as a random password alone on a line, or `echo hunter2 | sudo -S ...`
- Unlabelled 40 or 64-digit hex values, because they look like git commits and checksums
- Secrets split across lines, for example by tmux
- Anything inside base64 (apart from private keys), compressed or encrypted text
- MAC addresses written with no separators, such as `00005e005301`, because they look like Docker container IDs
- MAC addresses made only of single digits, such as `1:2:3:4:5:6`, unless a word like `ether` or `at` comes right before them
- Disk names in `/dev/disk/by-id` with no digit after the first word, because nothing there looks like a serial number
- Private keys in base64 that come after other text, or have lost their `BEGIN` line
- Wallet seed phrases, `{SSHA}` hashes and Cisco type 7 and 9 passwords
- Links that are secret themselves, such as Healthchecks ping URLs
- Passwords in commands it doesn't know, such as `chpasswd`, `zip -P`, `nmcli ... password x` or `psexec.py user:pass@host`

It sometimes hides too much. For example, a date written as `26-12-30-17-44-00` looks exactly like a MAC address.

It also can't tell what you meant to clear. See [Fix Cmd+K](#fix-cmdk).

To capture the terminal, Ghostty writes the raw text to a temp file and puts the file's path on the clipboard. The script deletes the file as soon as it has read it, but a crash or `kill -9` at the wrong moment could leave it behind. If something else changes the clipboard at the same moment, the script can't be sure which file is its own. It then stops, leaves the file alone and tells you how to find it. Clipboard managers may also keep a copy of the result.

## Where it came from

Written with AI help (Claude), then revised after a second AI reviewed it. The test suite has passed on macOS 27 and Linux, but not every version was run on both. The Ghostty capture has been tried for real. **No person has reviewed the code yet.**

Most useful things to check:

1. Secret formats it misses
2. Input that makes it hide only part of a secret
3. The temp file handling in `take_raw_file` and `grab`
4. Anything that could send data off the machine

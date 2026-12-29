# redacted

Hides secrets, email addresses and public IPs in terminal output, so it's safer to paste into an AI chat, a ticket or a forum.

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
```

The first two replace exact text with a label. `keep` stops addresses at that domain from being hidden as emails.

This file holds the real values you're hiding, so **don't share it**. Run `chmod 600` on it. A line the script can't read stops it on purpose, because skipping it would leak that value.

## What it hides

- Private keys, passwords, API keys, cookies and tokens, by label (`password=...`) or by known shape
- Credentials in URLs, common config formats and Kubernetes Secrets
- Email addresses, and public IPv4 and IPv6 addresses

## What it keeps

Private IPs, hostnames, usernames, file paths, MAC addresses, public keys and SSH fingerprints.

## What it misses

- Secrets with nothing to identify them, such as a random password alone on a line, or `echo hunter2 | sudo -S ...`
- Unlabelled 40 or 64-digit hex values, because they look like git commits and checksums
- Secrets split across lines, for example by tmux
- Anything inside base64, compressed or encrypted text

It also can't tell what you meant to clear. See [Fix Cmd+K](#fix-cmdk).

To capture the terminal, Ghostty writes the raw text to a temp file and puts the file's path on the clipboard. The script deletes the file as soon as it has read it, but a crash or `kill -9` at the wrong moment could leave it behind. If something else changes the clipboard at the same moment, the script can't be sure which file is its own. It then stops, leaves the file alone and tells you how to find it. Clipboard managers may also keep a copy of the result.

## Where it came from

Written with AI help (Claude), then revised after a second AI reviewed it. The tests pass on macOS 27, and the Ghostty capture has been tried for real. **No person has reviewed the code yet.**

Most useful things to check:

1. Secret formats it misses
2. Input that makes it hide only part of a secret
3. The temp file handling in `take_raw_file` and `grab`
4. Anything that could send data off the machine

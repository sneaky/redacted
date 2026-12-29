#!/usr/bin/env perl
# redacted: hide secrets, emails and public IPs in text before you share it.
#
#   some-command 2>&1 | redacted              piped output -> clipboard
#   some-command 2>&1 | redacted -o out.txt   piped output -> new file
#   redacted                                  this Ghostty terminal -> clipboard
#   redacted -o out.txt                       this Ghostty terminal -> new file
#   -f                                        with -o, replace an existing file
#
# Your own values go in ~/.config/redacted/rules, one per line:
#   text to hide => label
#   keep example.com        (user@example.com is not treated as an email)
#
# LIMITS. This is a safety net, not a guarantee. Read the result before sharing.
#  * It works from labels (password=...) and known shapes (ghp_...). A random
#    password alone on a line, one mentioned in a sentence or piped with echo, or an
#    unlabelled 40 or 64-digit hex value gets through.
#  * A secret split across lines by tmux or another program can get through.
#  * Hostnames, usernames, file paths, MACs and private IPs are kept.
#  * It cannot see inside base64, compressed or encrypted text.
#  * Ghostty writes the raw terminal text to a temp file. It is deleted as soon as
#    it has been read, but kill -9 or a crash at the wrong moment could leave it behind.
#  * Cmd+K at a prompt can leave old text in Ghostty's scrollback, where you can't see
#    it but this still captures it. The README has a fix, and what the fix misses.
#  * Clipboard managers, and Apple's Universal Clipboard, may keep or sync a copy.
#
# It makes no network connections and only runs pbcopy and osascript.
use strict;
use warnings;
use Cwd qw(realpath);
use Encode qw(decode encode);
use Fcntl qw(:DEFAULT :mode);
use File::Basename qw(dirname);
use File::Temp ();
use Getopt::Long qw(:config no_ignore_case bundling);
use POSIX ();
use Socket qw(inet_pton AF_INET6);

my $BIN = '/usr/bin';    # fixed paths, so $PATH can't substitute another program
umask 077;

my $asked;               # osascript, while Ghostty may still hand us a raw file
my $said = '';           # its answer: the raw file's path, "none" or "unsure"
my ($stuck, $gone);      # a file we couldn't open or delete, and whether we deleted ours
my @STOP = qw(INT TERM HUP);
$SIG{$_} = sub { @SIG{@STOP} = ('IGNORE') x @STOP; exit 130 } for @STOP;
$SIG{PIPE} = 'IGNORE';
END {
    my $code = $?;
    if ($asked) {
        print STDERR "redacted: waiting for Ghostty, so no unredacted copy is left behind\n" if $code == 130;
        if (may_have_saved()) { eval { take_raw_file() }; report() }
    }
    $? = $code;
}

sub report {
    print STDERR $gone ? "redacted: cleaned up. The unredacted copy was deleted.\n"
        : $stuck ? "redacted: NOT cleaned up. This file may be unredacted. Check it, then delete it yourself: $stuck\n"
        : qq{redacted: cleanup NOT confirmed. Ghostty may have left an unredacted copy. To check: find "\$TMPDIR" -maxdepth 2 -name screen.txt\n};
}

my ($out, $force, $help);
my $usage = "Usage: command 2>&1 | redacted [-o file [-f]]\n       redacted [-o file [-f]]   (captures this Ghostty terminal)\n";
GetOptions('o|output=s' => \$out, 'f|force' => \$force, 'h|help' => \$help) or die $usage;
if ($help) { print $usage; exit 0 }
die "redacted: unexpected argument '$ARGV[0]' (did you mean -o $ARGV[0]?)\n" if @ARGV;
check_target($out, $force) if defined $out;

# Three characters that clean() strips from the input, so only this script can add
# them. $L and $R wrap a label, so text that merely looks like "<label>" is never
# mistaken for something already hidden. $P marks a prompt line.
my ($L, $R, $P) = ("\x{FDD0}", "\x{FDD1}", "\x{FDD2}");
my %count;
sub hit { my $label = shift; $count{$label}++; return "$L$label$R" }

my ($rules, $keep) = load_rules("$ENV{HOME}/.config/redacted/rules");

my $screen = -t STDIN;
my $text   = $screen ? capture_ghostty() : do { binmode STDIN; local $/; my $s = <STDIN>; defined $s ? $s : '' };
# Our reserved characters, as bytes. The decoder would turn them into U+FFFD first,
# and one inside a label ("pass?word=") would then stop it from matching.
$text =~ s/\xEF\xB7[\x90-\xAF]//g;
$text = redact(clean(decode('UTF-8', $text), $screen));
$text =~ s/$L/</g; $text =~ s/$R/>/g;
$text =~ s/\A\n+//; $text =~ s/\s*\z/\n/;
die 'redacted: nothing to copy', ($screen ? ' yet. Run something first.' : ''), "\n" unless $text =~ /\S/;

my $bytes = encode('UTF-8', $text);
my $where;
if (defined $out) { write_file($out, $bytes, $force); $where = "Saved to $out" }
else              { set_clipboard($bytes);            $where = 'Copied' }
my $lines = ($text =~ tr/\n//);
my $sum = join ', ', map { "$count{$_} $_" } sort keys %count;
print STDERR "$where: $lines line", ($lines == 1 ? '' : 's'), '. Hidden: ', ($sum || 'nothing'), ". Check it before sharing.\n";
exit 0;

# ==== cleanup ==============================================================
sub clean {
    my ($t, $is_screen) = @_;
    $t =~ s/[\x{FDD0}-\x{FDEF}]//g;
    $t =~ s/(?:\e\]|\x{9D})[^\a\e\x{9C}\n]*(?:\a|\e\\|\x{9C})?//g;      # titles, links
    $t =~ s/(?:\e[PX^_])[^\e\n]*(?:\e\\)?//g;
    $t =~ s/(?:\e\[|\x{9B})[0-?]*[ -\/]*[@-~]//g;                       # colors, cursor
    $t =~ s/\e[ -\/]*[0-~]//g;
    1 while $t =~ s/[^\n\x08]\x08//g;                                   # overstrike
    $t =~ s/\r+\n/\n/g;
    $t =~ s/^[^\n]*\r(?=[^\n])//mg;                                     # progress bars: final state
    $t =~ s/[\x00-\x08\x0B-\x1F\x7F-\x9F]//g;
    $t =~ s/[\x{AD}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2069}\x{FEFF}]//g;  # invisible
    my $pua = qr/[\x{E000}-\x{F8FF}\x{F0000}-\x{FFFFD}]/;
    # A symbol counts as a prompt under a powerline, or if this command's own prompt
    # uses it. Other symbols are usually file icons.
    my $end = $is_screen ? last_line($t) : '';
    my $own = $end =~ /^\s*($pua)\s/ ? $1 : '';
    # This command as typed: a prompt we know, then "redacted", then only options or
    # another command. A line that just mentions the word is output.
    my $typed = length $end < 1000 && $end =~ m{
        ^(?: \s*$pua | .*[\x{E0B0}-\x{E0B7}] | \$ | \x{276F}             # icon, powerline, plain
           | \S+@\S+[ ]\S+[ ]% | \S+@\S+[\$\#] | \[\S+@\S+[ ]\S+\][\$\#] )   # zsh, bash
        \s+ (?:.*[;&|]\s*)? (?:\S*/)?redacted (?:\s+-.*|\s*[;&|].*)? \z}x;
    my $under = 0;
    $t = join "\n", map {
        my $l = $_;
        my $bar = $l =~ /[\x{E0B0}-\x{E0B7}]/;
        if ($bar) {                                                     # powerline prompt
            $l =~ s/$pua/ /g; $l =~ s/\s+/ /g; $l =~ s/^ | $//g; $l = "$P# $l";
        } elsif ($l =~ /^\s*($pua)(?=\s|$)/ && ($under || $1 eq $own)) {
            $l =~ s/^\s*$pua/$P\$/;                                     # prompt symbol -> $
        }
        $under = $bar;
        $l =~ s/$pua//g;
        $l =~ s/\s+$//;
        $l;
    } split /\n/, $t, -1;
    $t =~ s/\n{3,}/\n\n/g;
    if ($is_screen) {
        # This command. The row above it stays: usually it's the top of the same prompt,
        # but it can't be told apart from the last line of some output.
        $t = drop_last_line($t) if $typed;
        # Prompts with nothing typed, only at the very top, where Cmd+K leaves them.
        # Further down, one could be real output, such as a saved terminal log.
        $t =~ s/\A\n*(?:$P# [^\n]*\n$P\$(?:\n+(?=$P)|\s*\z))+//;
        $t =~ s/\A\n*Last login: [^\n]* on (?:ttys\d+|console)(?:\n+|\z)//;  # new window banner
        # In a new or cleared window, the top of our own prompt is all that's left.
        $t = '' if $typed && length $own && $t =~ /\A\n*$P# [^\n]*\s*\z/;
    }
    $t =~ s/$P//g;
    return $t;
}

# The last line with anything on it, and the text without that line.
sub last_line {
    my $t = shift;
    $t =~ s/\s+\z//;
    return substr $t, rindex($t, "\n") + 1;
}

sub drop_last_line {
    my $t = shift;
    $t =~ s/\s+\z//;
    my $at = rindex $t, "\n";
    return $at < 0 ? '' : substr $t, 0, $at;
}

# ==== redaction ============================================================
sub redact {
    my $t = shift;

    # Your own rules. \Q...\E and /e keep both sides literal.
    for my $r (@$rules) {
        my ($v, $label) = @$r;
        $t =~ s/(?<![A-Za-z0-9])\Q$v\E(?![A-Za-z0-9])/hit($label)/gie;
    }

    # --- private keys, including ones cut off at either end ---
    my $b64 = qr{(?:[ \t>|]*[A-Za-z0-9+/=]{16,}[ \t]*(?:\n|\z))};
    $t =~ s/-{4,5} ?BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)? ?-{4,5}(?:(?!-{4,5} ?BEGIN ).)*?-{4,5} ?END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)? ?-{4,5}/hit('private-key')/gse;
    $t =~ s/-{4,5} ?BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)? ?-{4,5}[^\n]*\n?(?:[A-Za-z-]+: [^\n]*\n)*\n?$b64*(?:[ \t]*[A-Za-z0-9+\/=]+(?=\n|\z))?/hit('private-key')."\n"/ge;
    $t =~ s/^$b64*[^\n]*-{4,5} ?END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)? ?-{4,5}/hit('private-key')/gme if $t =~ /END [A-Z0-9 ]*PRIVATE KEY/;
    $t =~ s/b3BlbnNzaC1rZXktdjE[A-Za-z0-9+\/=]*\s*$b64*/hit('private-key')."\n"/ge;
    $t =~ s/^(Private-Lines: \d+\n)$b64+/$1.hit('private-key')."\n"/gme;
    $t =~ s/AGE-SECRET-KEY-1[0-9A-Z]+/hit('private-key')/gie;

    $t = kubernetes($t);

    # --- tokens with a known shape ---
    $t =~ s/\beyJ[\w-]{8,}\.[\w-]+\.[\w-]*/hit('jwt')/ge;
    $t =~ s/(?<![A-Za-z0-9])(?:
          gh[pousr]_\w{20,} | github_pat_\w{20,} | gl(?:pat|dt|rt|cbt|ptt|ft|soat|oas)-[\w.-]{16,}
        | (?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}
        | AIza[\w-]{30,} | ya29\.[\w-]{20,} | GOCSPX-[\w-]{20,}
        | (?:sk|rk)_(?:live|test)_\w{10,} | whsec_[\w+\/=]{16,} | sk-[\w-]{20,}
        | xox[a-z]-[\w-]{10,} | xapp-[\w-]{10,} | SG\.[\w-]{16,}\.[\w-]{16,}
        | npm_\w{30,} | pypi-[\w-]{30,} | dckr_(?:pat|oat)_[\w-]{16,} | hf_\w{20,}
        | do[opr]_v1_[0-9a-f]{32,} | hv[sbr]\.[\w-]{16,} | shp(?:at|ss|ca|pa)_[0-9a-f]{20,}
        | tskey-[\w-]{10,} | ops_[\w-]{20,} | lin_api_\w{20,} | ATATT3[\w=-]{20,} | NRAK-\w{20,}
        | key-[0-9a-f]{32} | dapi[0-9a-f]{32} | A3(?:-[A-Z0-9]{5,6}){5,6} | \d{8,10}:AA[\w-]{32,}
        )/hit('token')/gxe;
    $t =~ s{(hooks\.slack\.com/(?:services|workflows|triggers)/)[\w/-]+}{$1.hit('token')}gie;
    $t =~ s{(discord(?:app)?\.com/api/(?:v\d+/)?webhooks/)\d+/[\w-]+}{$1.hit('token')}gie;
    $t =~ s/\beyJ[A-Za-z0-9+\/_-]{40,}={0,2}/hit('token')/ge;                       # base64 JSON
    $t =~ s/\$(?:2[abxy]|5|6|7|y|gy|argon2(?:id?|d)|scrypt|pbkdf2[\w-]*|apr1|1)\$[\w.\/+=,\$-]{12,}/hit('password-hash')/ge;

    # --- headers and URLs ---
    $t =~ s/\b((?:Proxy-)?Authorization["']?\s*[:=]\s*["']?(?:(?:Basic|Bearer|Digest|Token|ApiKey|Negotiate|AWS4-HMAC-SHA256)\s+)?)([^\s"'$L][^\n"']*)/$1.hit('token')/gie;
    $t =~ s/\b(Bearer\s+)([\w.~+\/=-]{12,})/$1.hit('token')/gie;
    $t =~ s/\b((?:Set-)?Cookie:[ \t]*)([^\s$L][^\n]*)/$1.hit('cookie')/gie;
    $t =~ s{((?:\b[a-z][a-z0-9+.-]*:|(?<![:\w/]))//[^\s:/@"'<>]*:)(?!\d{1,5}(?:[/?#\s"']|$))([^\s"'`]{1,1000})(?=@[^\s@/])}{$1.hit('password')}gime;
    $t =~ s{(\b[a-z][a-z0-9+.-]*://)[^\s:/@"'$L]{20,}(?=@)}{$1.hit('token')}gie;
    $t =~ s{([?&;](?:X-Amz-(?:Signature|Credential|Security-Token)|sig|signature|key|auth|code|access_token|sid)=)([^\s"'&<>$L]{6,})}{$1.hit('secret')}gie;

    # --- labelled secrets ---
    my $word = qr/(?:
          pass(?:word|wd|phrase|code) | (?-i:(?<![a-z])pass|PASS) | pwd | secret | token | credentials?
        | (?:api|private|pre-?shared|shared|secret|access|account|encryption|signing|master|session|storage|license)[ _-]?key
        | client[_-]?key[_-]?data | session[_-]?id | (?<![a-z])psk | (?-i:(?<![A-Z0-9])(?!PUBLIC_)[A-Z0-9]{1,40}_KEY)
        )(?:[_-]?(?:id|hash|base64|b64|value|data|old|new|current|\d{1,3}))?/xi;
    my $sep = qr/\\*["']?\]?(?:[ \t]*\([^()\n]{1,30}\))?[ \t]*(?:=>|:=|[:=])[ \t]*/;
    my $hide = sub {
        my ($p, $v) = @_;
        return $p.$v if $v =~ /^$L[^$R]*$R["',;})\]]*$/ || is_placeholder($v);
        return $p . hit('secret');
    };
    # YAML blocks: "password: |" followed by more-indented lines
    $t =~ s/^([ \t]*(?:- )?)([^\n:]*$word["']?:[ \t]*[|>][+-]?\d?)[ \t]*\n((?:\1[ \t]+[^\n]*(?:\n|\z)|[ \t]*\n)+)/"$1$2\n$1  ".hit('secret')."\n"/gmie;
    # name\/value pairs used by Kubernetes, ECS and Compose
    $t =~ s/(["']?name["']?\s*:\s*["']?[\w.-]*$word["']?[ \t]*,?\s*["']?value["']?\s*:[ \t]*)("(?:\\.|[^"\\])*"|'[^']*'|[^\s,}]+)/$hide->($1,$2)/gie;
    $t =~ s/(\bkey\s*=\s*["'][\w.:-]*$word["']\s+value\s*=\s*)("[^"\n]*"|'[^'\n]*')/$hide->($1,$2)/gie;       # .NET config
    $t =~ s/($word$sep\{\s*["']?value["']?\s*:\s*)("(?:\\.|[^"\\])*"|[^\s,}]+)/$hide->($1,$2)/gie;
    # lists: "passwords": ["a", "b"]
    $t =~ s/(${word}s?$sep)(\[[^\]\n]*\])/$hide->($1,$2)/gie;
    # quoted values that run over several lines
    $t =~ s/($word$sep)("(?:\\.|[^"\\\n])*\n(?:\\.|[^"\\]){0,4000}"|'[^'\n]*\n[^']{0,4000}')(?=[ \t]*[,;]?[ \t]*(?:\n|\z))/$hide->($1,$2)/gsie;
    $t =~ s/([?&][\w.-]*$word=)([^\s"'&]+)/$hide->($1,$2)/gie;                       # URL parameters
    $t =~ s{(<([\w:-]*$word)(?:\s[^>\n]*)?>)([^<\n]+)(?=</)}{$hide->($1,$3)}gie;     # <ApiKey>x<\/ApiKey>
    $t =~ s/(?<!\?)(?<!&)($word$sep)(?!\{\s*["']?value\b)("(?:\\.|[^"\\\n])*"[^\s,;})\]]*|'[^'\n]*'[^\s,;})\]]*|(?![ \t])\S+)/$hide->($1,$2)/gie;
    $t =~ s/\b(pass(?:word|phrase|code)?:[ \t]+${L}secret$R)[ \t]+[^\n]+/$1/gi;      # several words
    $t =~ s/(\s--?(?:[\w-]*-)?$word[ \t]+)(?!-)("[^"\n]*"|'[^'\n]*'|\S+)/$hide->($1,$2)/gie;
    $t =~ s/(["']?\b_?auth["']?[ \t]*[:=][ \t]*["']?)([A-Za-z0-9+\/]{8,}={0,2})(?=["'\s,]|$)/$1.hit('secret')/gime;

    # --- secrets that follow a command or keyword ---
    $t =~ s/^([ \t]*(?:machine[^\n]*?[ \t])?(?:password|requirepass|masterauth)[ \t]+)([^\s$L=:]+)(?=[ \t]*$)/$hide->($1,$2)/gime;
    $t =~ s/\b(IDENTIFIED (?:WITH \S+ )?BY (?:PASSWORD )?|password is:?[ \t]+)("[^"\n]*"|'[^'\n]*'|\S+)/$hide->($1,$2)/gie;
    $t =~ s/\b((?:docker|podman|helm|oras|crane|skopeo)\b[^\n|;]{0,80}\blogin\b[^\n|;]{0,300}?[ \t]-p[ \t=]*|sshpass[ \t]+-p[ \t]*)("[^"\n]*"|'[^'\n]*'|\S+)/$hide->($1,$2)/ge;
    $t =~ s/\b((?:mysql|mariadb)(?:dump|admin)?\b[^\n|;]{0,300}?[ \t]-p)(?=\S)("[^"\n]*"|'[^'\n]*'|\S+)/$hide->($1,$2)/ge;
    $t =~ s/((?:^|[ \t])(?:-u|--user|--proxy-user)[ \t=]*["']?[^\s:"'\/]+:)([^\s"'$L\/][^\s"']*)/$1.hit('password')/gme;
    $t =~ s/^([\w.*-]+:(?:\*|\d{4,5}):[^\s:]+:[^\s:]+:)(\S+)$/$1.hit('password')/gme;   # .pgpass

    # --- unlabelled keys with a recognisable length ---
    # WireGuard keys: private and public look the same, so keep only labelled public ones
    $t =~ s{((?:public[ _]?key|peer)["']?[ \t]*[:=]?[ \t]*)?(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=])}{defined $1 ? "$1$2" : hit('key')}gie;
    $t =~ s{(?<![A-Za-z0-9+/=_.:-])([A-Za-z0-9+/]{40})(?![A-Za-z0-9+/=_.-])}{my $v = $1; $v =~ /[a-z]/ && $v =~ /[A-Z]/ && $v =~ /\d/ ? hit('key') : $v}ge;
    $t =~ s/(?<![\w:-])[0-9a-f]{32}(?![\w-])/hit('hex-key')/gie;

    # --- email addresses ---
    $t =~ s{(?<![\w.+%-])([\w.+%-]+)@((?:[a-z0-9-]+\.)+[a-z]{2,})(?![\w-])}{$keep->{lc $2} || $1 eq 'git' ? "$1\@$2" : hit('email')}gie;

    # --- IP addresses ---
    $t =~ s{(?<![0-9A-Za-z:.])([0-9A-Fa-f]{0,4}:[0-9A-Fa-f:.]*[0-9A-Fa-f:])}{ipv6($1)}ge;
    # a.b.c.d, also inside hostnames, and a.b.c.d.port as tcpdump prints it
    $t =~ s{(?<!\d)(?<!\d\.)((?:\d{1,3}\.){3}\d{1,3})(?=(?:\.\d{1,5})?(?!\.?\d))}{public_v4(split /\./, $1) ? hit('public-ip') : $1}ge;
    $t =~ s{(?:(?<=ec2-)|(?<!\d)(?<!\d-))((?:\d{1,3}-){3}\d{1,3})(?!-?\d)}{public_v4(split /-/, $1) ? hit('public-ip') : $1}ge;
    return $t;
}

# Only values that clearly are not secrets. Words like "changeme" are hidden,
# because people really do use them as passwords.
sub is_placeholder {
    my $v = shift;
    $v =~ s/^["']|["',;]+$//g;
    return $v =~ /^(?:|true|false|yes|no|none|null|nil|\(hidden\)|<[A-Za-z][\w -]*>|[*x]{3,}|\.{3}|\$[{(][^\s})]*[})]|\$[A-Z_][A-Z0-9_]*|\{\{.*|your[_-][\w-]*(?:key|token|password|secret)[\w-]*)$/
        || $v =~ /^\[\s*\]?$/ || $v =~ /^\{\}?$/ || $v =~ /^[|>][+-]?\d?$/;
}

# In a Kubernetes Secret, hide every value under data: or stringData:.
sub kubernetes {
    my $t = shift;
    return $t unless $t =~ /kind["']?\s*:\s*["']?Secret\b/;
    $t =~ s/(["'](?:data|stringData)["']\s*:\s*\{)([^{}]*)(?=\})/my ($h, $b) = ($1, $2); $b =~ s{(:\s*)"(?:\\.|[^"\\])*"}{$1.hit('secret')}ge; $h.$b/ge;
    my @docs = split /(^---[^\n]*\n)/m, $t, -1;
    for my $doc (@docs) {
        next unless $doc =~ /^[ \t-]*kind:\s*["']?Secret\b/m;
        my ($in, $child, $skip);
        my @o;
        for my $line (split /\n/, $doc, -1) {
            my ($ws) = $line =~ /^([ \t]*)/;
            my $n = length $ws;
            if (defined $in && $line =~ /\S/ && $n <= $in) { undef $in }
            if (defined $in && $line =~ /\S/) {
                $child = $n unless defined $child;
                if ($n > $child) { next if $skip; $skip = 1; push @o, $ws . hit('secret'); next }
                $skip = 0;
                if ($line =~ /^(\s*["']?[\w.\/-]+["']?:[ \t]*)(.*)$/) {
                    my ($k, $v) = ($1, $2);
                    push @o, ($v eq '' || $v =~ /^[|>][+-]?\d?\s*$/) ? $line : $k . hit('secret');
                } else { push @o, $ws . hit('secret') }
                next;
            }
            ($in, $child, $skip) = ($n, undef, 0) if $line =~ /^[ \t]*(?:data|stringData):\s*$/;
            push @o, $line;
        }
        $doc = join "\n", @o;
    }
    return join '', @docs;
}

# True for addresses that can belong to someone on the internet.
sub public_v4 {
    my ($a, $b, $c, $d) = @_;
    return 0 if grep { $_ > 255 } @_;
    return 0 if $a == 0 || $a == 10 || $a == 127 || $a >= 224;
    return 0 if $a == 100 && $b >= 64 && $b <= 127;                    # carrier NAT, Tailscale
    return 0 if $a == 169 && $b == 254;
    return 0 if $a == 172 && $b >= 16 && $b <= 31;
    return 0 if $a == 192 && $b == 168;
    return 0 if $a == 192 && $b == 0 && ($c == 0 || $c == 2);          # protocol, documentation
    return 0 if $a == 198 && ($b == 18 || $b == 19);                   # benchmarking
    return 0 if ($a == 198 && $b == 51 && $c == 100) || ($a == 203 && $b == 0 && $c == 113);
    return 1;
}

# Let the system's own parser decide what is an IPv6 address.
sub ipv6 {
    my $s = shift;
    return $s if ($s =~ tr/://) < 2;
    my ($addr, $tail) = $s =~ /^((?:[0-9A-Fa-f.]*:){2,9}[0-9A-Fa-f.]*)(.*)\z/s ? ($1, $2) : ($s, '');
    my $bin = inet_pton(AF_INET6, $addr);
    while (!defined $bin && $addr =~ s/([:.][0-9A-Fa-f]*)\z//) {       # "addr:" or "addr.port"
        $tail = $1 . $tail;
        last if ($addr =~ tr/://) < 2;
        $bin = inet_pton(AF_INET6, $addr);
    }
    return $s unless defined $bin;
    my @w = unpack 'n8', $bin;
    my $public;
    my @v4 = unpack 'C4', substr $bin, 12;
    if    (!grep { $_ } @w[0..4])                      { $public = ($w[5] == 0xFFFF || ($w[5] == 0 && $w[6])) && public_v4(@v4) }  # mapped, compatible
    elsif ($w[0] == 0x64 && $w[1] == 0xFF9B)           { $public = public_v4(@v4) }      # NAT64
    elsif ($w[0] == 0x2001 && $w[1] == 0x0DB8)         { $public = 0 }                   # documentation
    elsif ($w[0] == 0x3FFF && $w[1] < 0x1000)          { $public = 0 }                   # documentation
    else { $public = ($w[0] & 0xE000) == 0x2000 }                                       # global unicast
    return $public ? hit('public-ipv6') . $tail : $s;
}

# ==== rules file ===========================================================
# Anything wrong here stops the script. Skipping a bad rule would leak the value
# it was meant to hide. Messages give line numbers, never the contents.
sub load_rules {
    my $file = shift;
    return ([], {}) unless -e $file || -l $file;
    open my $fh, '<', $file or die "redacted: can't read $file: $!\n";
    my @st = stat $fh;
    die "redacted: $file is not a regular file\n" unless S_ISREG($st[2]);
    die "redacted: $file belongs to another user, so I won't trust it\n" unless $st[4] == $> || $st[4] == 0;
    die "redacted: other users can change $file. Run: chmod 600 $file\n" if $st[2] & 022;
    my (@r, %k);
    while (my $line = <$fh>) {
        $line = eval { decode('UTF-8', $line, Encode::FB_CROAK) };
        die "redacted: $file line $.: not valid UTF-8\n" unless defined $line;
        $line =~ s/^\s+|\s+$//g;
        next if $line eq '' || $line =~ /^#/;
        if ($line =~ /^keep\s+((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})$/) { $k{lc $1} = 1; next }
        my ($v, $label) = $line =~ /^(.+?)\s*=>\s*<?([^<>]+?)>?$/
            or die "redacted: $file line $.: expected 'text => label' or 'keep example.com'\n";
        die "redacted: $file line $.: text to hide must be at least 3 characters\n" if length $v < 3;
        $label =~ s/ +/-/g;
        die "redacted: $file line $.: labels can use letters, numbers, - and _ (40 at most)\n"
            unless $label =~ /^[A-Za-z][A-Za-z0-9_-]{0,39}$/;
        push @r, [$v, $label];
    }
    close $fh;
    return ([sort { length $b->[0] <=> length $a->[0] } @r], \%k);
}

# ==== file output ==========================================================
sub check_target {
    my ($f, $replace) = @_;
    my @st = lstat $f or return;
    die "redacted: $f is a symbolic link, so I won't write to it\n" if S_ISLNK($st[2]);
    die "redacted: $f is not a regular file\n" unless S_ISREG($st[2]);
    die "redacted: $f already exists. Add -f to replace it.\n" unless $replace;
    die "redacted: $f belongs to another user\n" unless $st[4] == $>;
}

sub write_file {
    my ($f, $data, $replace) = @_;
    check_target($f, $replace);
    if ($replace) {      # write beside it, then swap, so a failure keeps the old file
        my $tmp = File::Temp->new(TEMPLATE => '.redacted-XXXXXXXX', DIR => dirname($f), UNLINK => 1);
        binmode $tmp;
        (print {$tmp} $data) && close $tmp or die "redacted: can't write $f: $!\n";
        rename $tmp->filename, $f or die "redacted: can't write $f: $!\n";
        return;
    }
    sysopen my $fh, $f, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600 or die "redacted: can't write $f: $!\n";
    binmode $fh;
    unless ((print {$fh} $data) && close $fh) { my $e = $!; unlink $f; die "redacted: can't write $f: $e\n" }
}

# ==== clipboard and Ghostty ================================================
sub set_clipboard {
    local $ENV{LC_ALL} = 'en_US.UTF-8';
    local @SIG{@STOP} = ('IGNORE') x @STOP;      # stopping halfway could copy half, or nothing
    open my $p, '|-', "$BIN/pbcopy" or die "redacted: can't run pbcopy: $!\n";
    binmode $p;
    my $ok = print {$p} $_[0];
    close $p && $ok or die "redacted: pbcopy failed, so the clipboard may not hold the result\n";
}

# Asks Ghostty to save the terminal we run in, found by its tty: the front window could
# be a different one by now. (Ghostty 1.3 and older can't look a terminal up this way.)
#
# The path comes back on the clipboard, where another capture's path could land too. So
# this compares the clipboard's change count. Ghostty changes the clipboard once, before
# it answers. If the count went up by exactly one, that change was ours, and so is the path.
# The count has to be read last: it goes up just before new contents land.
sub ask {
    my $tty = shift;
    return map { ('-e', $_) } split /\n/, <<"END_OF_SCRIPT";
use framework "AppKit"
set theBoard to current application's NSPasteboard's generalPasteboard()
tell application "Ghostty" to set theTerminal to first terminal whose tty is "$tty"
set countBefore to (theBoard's changeCount()) as integer
try
tell application "Ghostty" to set didSave to (perform action "write_screen_file:copy" on theTerminal)
if didSave is false then return "none"
set thePath to theBoard's stringForType:"public.utf8-plain-text"
set countAfter to (theBoard's changeCount()) as integer
if countAfter is (countBefore + 1) and thePath is not missing value then return thePath as text
end try
return "unsure"
END_OF_SCRIPT
}

# Wait for osascript's answer. False if Ghostty was never asked, or saved nothing.
# sysread, because Ctrl+C can interrupt this and END then has to carry on where it was.
sub may_have_saved {
    while (defined fileno $asked) {
        my $n = sysread $asked, $said, 4096, length $said;
        last unless $n || !defined $n && $! == POSIX::EINTR();
    }
    my $ended = close $asked;
    return $said ne "none\n" if length $said;
    return $ended || $? & 127;                                          # no answer: only a plain failure means it never asked
}

# Read our raw file, delete it and return the text. The checks are a second line of
# defence, in case the path is not what we expect.
sub take_raw_file {
    chomp(my $path = $said);
    return unless $path =~ m{^/[^\n\0]+\z};
    my @st = lstat $path or return;
    return unless S_ISREG($st[2]) && $st[4] == $> && $st[9] >= $^T;
    my $real = realpath($path);
    return unless defined $real && $real =~ m{^(?:/private)?/(?:var/folders|tmp)/(?:.+/)?[\w-]{22}/screen\.txt\z};
    $stuck = $real;
    sysopen my $fh, $real, O_RDONLY | O_NOFOLLOW or return;
    my @now = stat $fh;
    return unless $now[0] == $st[0] && $now[1] == $st[1];
    binmode $fh;
    my $raw = do { local $/; <$fh> };
    $gone = unlink $real if defined $raw;
    rmdir dirname($real);                                               # only works if empty
    return $raw;
}

sub grab {
    my $tty = shift;
    {
        # Ctrl+C must not stop osascript. Ghostty would write the file anyway, and we
        # would have no way to know when.
        local @SIG{@STOP} = ('IGNORE') x @STOP;
        open $asked, '-|', "$BIN/osascript", ask($tty)
            or do { undef $asked; die "redacted: can't run osascript: $!\n" };
    }
    if (!may_have_saved()) {
        undef $asked;
        die length $said ? "redacted: Ghostty couldn't save this terminal\n"
            : "redacted: Ghostty refused. This needs Ghostty 1.4 or later, and permission in System Settings > Privacy & Security > Automation.\n";
    }
    my $raw = take_raw_file();
    return undef unless defined $raw;
    report() unless $gone;
    undef $asked;
    return $raw;
}

sub capture_ghostty {
    die "redacted: nothing piped in, and this isn't a local Ghostty window\n"
        if ($ENV{TERM_PROGRAM} || '') ne 'ghostty' || grep { $ENV{$_} } qw(TMUX STY ZELLIJ SSH_CONNECTION);
    my ($tty) = (POSIX::ttyname(0) || '') =~ m{\A(/dev/[\w/]+)\z}
        or die "redacted: can't tell which terminal this is\n";
    # Ghostty's "screen" is the scrollback plus what's visible, so one file has it all.
    # Asking for the scrollback on its own gets no answer until something scrolls.
    my $raw = grab($tty);
    if (!defined $raw) {
        @SIG{@STOP} = ('IGNORE') x @STOP;        # Perl drops our handlers before END, which still has to clean up
        die "redacted: Ghostty didn't return the screen contents\n";
    }
    return $raw;
}

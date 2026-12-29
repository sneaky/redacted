#!/usr/bin/env perl
# Tests for redacted.pl. Every secret here is fake. Run it with:
#   perl redacted_test.pl
# It uses stand-ins for pbcopy, pbpaste and osascript, so your real clipboard and
# Ghostty are not touched. Needs only Perl's own modules.
use strict;
use warnings;
use utf8;
use Cwd ();
use Encode qw(decode encode);
use File::Basename qw(dirname);
use File::Temp qw(tempdir);
use Test::More;
binmode Test::More->builder->$_, ':utf8' for qw(output failure_output);

my $src = $ARGV[0] || dirname(__FILE__) . '/redacted.pl';
open my $in, '<', $src or die "can't read $src: $!\n";
my $code = do { local $/; <$in> };
my $w = tempdir('redacted-test-XXXXXX', TMPDIR => 1, CLEANUP => 1);
mkdir "$w/$_" for qw(bin home home/.config home/.config/redacted);
$code =~ s{my \$BIN = '/usr/bin'}{my \$BIN = '$w/bin'} or die "can't find \$BIN in $src\n";
my $slow = $code;                                # the same script, but "slowreport" pauses it just before it reports on cleanup
$slow =~ s{^sub report \{\n}{$&    if (-e '$w/slowreport') { open my \$m, '>', '$w/reporting'; close \$m; select undef, undef, undef, 1 }\n}m or die "can't find report() in $src\n";
put("$w/redacted", $slow);
put("$w/bin/pbcopy",  "#!/bin/sh\necho x >> $w/copies\n[ -e $w/copyfail ] && { cat >/dev/null; exit 1; }\n[ -e $w/slowcopy ] && { echo x > $w/copying; sleep 1; }\ncat > $w/clip\n");
put("$w/bin/pbpaste", "#!/bin/sh\ncat $w/clip\n");
put("$w/bin/osascript", <<"SH");
#!/bin/sh
[ -e $w/refuse ] && exit 1
if [ -e $w/badpath ]; then tee $w/clip < $w/badpath; echo; exit 0; fi
# The screen file holds the scrollback too. With no scrollback, Ghostty ignores a
# request for the scrollback file, so this only answers the first kind.
printf %s "\$*" > $w/asked; tty > $w/tty; cat $w/err > $w/printed
case "\$*" in *write_screen_file*) ;; *) exit 0;; esac
if [ -e $w/slow ]; then                      # AppleScript waits for Ghostty to finish
  rm -f $w/done
  perl -MPOSIX -e 'exit if fork; POSIX::setsid(); exec shift' $w/bin/ghostty </dev/null >/dev/null 2>&1
  echo x > $w/ready
  while [ ! -e $w/done ]; do sleep .05; done
  cat $w/path; echo; exit 0
fi
d=\$(mktemp -d /tmp/redacted-fake-XXXXXXXX)
cp $w/screen \$d/screen.txt
[ -e $w/locked ] && chmod 000 \$d/screen.txt; [ -e $w/pinned ] && chmod 500 \$d
printf %s "\$d/screen.txt" > $w/clip
if [ -e $w/hang ]; then echo x > $w/ready; sleep 2; fi
[ -e $w/other ] && { cat $w/other; echo; exit 0; }          # "unsure" or "none"
if [ -e $w/answer ]; then                    # exactly this, where PATH is the real path; then maybe die
  sed "s|PATH|\$d/screen.txt|" $w/answer | tr -d '\\n' | head -c \$(cat $w/cut 2>/dev/null || echo 9999)
  [ -e $w/killed ] && kill -9 \$\$; exit 0
fi
if [ -e $w/parts ]; then                     # the answer arrives in two halves, then a slow exit
  printf %s "\$d/scr"; echo x > $w/ready; sleep 1; echo een.txt; exec >&-; echo x > $w/ended; sleep 1; exit 0
fi
printf '%s\\n' "\$d/screen.txt"
exit 0
SH
# Ghostty is a separate process: Ctrl+C doesn't reach it. "slow" holds how long it takes
# to start writing, then to finish.
put("$w/bin/ghostty", <<"SH");
#!/bin/sh
read before during < $w/slow
[ "\$before" = never ] && exit
sleep \$before
d=\$(mktemp -d /tmp/redacted-fake-XXXXXXXX); echo partial > \$d/screen.txt; echo x > $w/writing
sleep \$during
cp $w/screen \$d/screen.txt; printf %s "\$d/screen.txt" | tee $w/path > $w/clip; echo x > $w/done
SH
chmod 0755, map { "$w/$_" } qw(redacted bin/pbcopy bin/pbpaste bin/osascript bin/ghostty);
$ENV{HOME} = "$w/home";
delete @ENV{qw(TMUX STY ZELLIJ SSH_CONNECTION)};
my $rules = "$w/home/.config/redacted/rules";
my $err = '';

# 'utf8', not 'UTF-8': the strict form replaces reserved characters before we can test them
sub put { my ($f, $s) = @_; open my $o, '>', $f or die "$f: $!"; binmode $o; print {$o} encode('utf8', $s); close $o }
sub get { my $f = shift; open my $i, '<', $f or return ''; local $/; my $s = <$i>; decode('UTF-8', defined $s ? $s : '') }
sub bytes { my $b = shift; open my $o, '>', "$w/in" or die; binmode $o; print {$o} $b; close $o; unlink "$w/clip"; system "$w/redacted < $w/in > /dev/null 2>&1"; return get("$w/clip") }
sub run {                                        # text in, clipboard out
    my ($text, @args) = @_;
    put("$w/in", $text); unlink "$w/clip";
    my $rc = system("$w/redacted @args < $w/in > /dev/null 2> $w/err");
    $err = get("$w/err");
    return ($rc >> 8) ? undef : get("$w/clip");
}
sub tty {                                        # run with a terminal, as when typed
    my $c = "$w/redacted " . join(' ', @_);
    local $ENV{TERM_PROGRAM} = 'ghostty';
    unlink "$w/copies";
    my $rc = $^O eq 'darwin' ? system("script -q /dev/null $c > $w/err 2>&1 < /dev/null")
                             : system("script -qec 'exec $c' /dev/null > $w/err 2>&1 < /dev/null");
    $err = get("$w/err");
    return $rc;
}
sub leftovers { my @f = glob '/tmp/redacted-fake-*'; return scalar @f }
sub cleanup   { system 'chmod -R u+rwx /tmp/redacted-fake-* 2>/dev/null; rm -rf /tmp/redacted-fake-*'; unlink map { "$w/$_" } qw(refuse badpath hang parts ended answer cut killed slowreport reporting slowcopy copying slow ready writing done copyfail other locked pinned) }
my $Z = 'Zq7canary9X';                           # must never appear in the output
sub hides { my ($name, $text) = @_; my $o = run($text); ok(defined $o && $o !~ /canary/i, "hides $name") or diag(defined $o ? $o : $err) }
sub keeps { my ($name, $text) = @_; my $o = run($text); is($o, "$text\n", "keeps $name") }

# ---- labelled secrets ----
hides @$_ for (
    ['KEY=value', "DB_PASSWORD=$Z"],              ['value with punctuation', "PASSWORD=a,b;$Z&c\"d'$Z"],
    ['value starting with <', "password=<$Z"],    ['value starting with $', "password=\$$Z"],
    ['JSON', "{\"password\": \"a\\\"$Z\"}"],      ['escaped JSON', "\\\"token\\\":\\\"$Z\\\""],
    ['JSON list', "\"passwords\": [\"a\", \"$Z\"]"], ['XML', "<ApiKey>$Z</ApiKey>"],
    ['YAML', "  api_key: $Z"],                    ['YAML block', "password: |\n  $Z\n  $Z\nnext: 1"],
    ['multi-line quotes', "TOKEN=\"line1\n$Z\nline3\""], ['several words', "password: correct $Z battery"],
    ['long option', "x --password $Z"],           ['option with =', "x --api-key=$Z"],
    ['APP_KEY', "APP_KEY=base64:$Z"],             ['ruby hash', ":password => '$Z'"],
    ['TOML', "client_secret = \"$Z\""],           ['numbered', "SECRET_2=$Z"],
    ['Kubernetes env', "- name: DB_PASSWORD\n  value: $Z"], ['ECS env', "{\"name\":\"DB_PASSWORD\",\"value\":\"$Z\"}"],
    ['colour codes inside a label', "pass\e[31mword=\e[0m$Z"], ['invisible characters', "pass\x{200B}word=$Z"],
    ['.netrc', "machine h login u password $Z"],  ['.pgpass', "db.local:5432:app:sneaky:$Z"],
    ['redis', "requirepass $Z"],                  ['SQL', "CREATE USER x IDENTIFIED BY '$Z'"],
    ['docker login', "docker login -u me -p $Z reg"], ['mysql -p', "mysql -u root -p$Z db"],
    ['sshpass', "sshpass -p $Z ssh h"],           ['.NET config', "<add key=\"ApiKey\" value=\"$Z\"/>"], ['credentials', "credentials=u:$Z"],
    ['nested value', "\"Password\": {\"value\": \"$Z\"}"], ['label with a note', "Password (new): $Z"],
    ['login without a scheme', "//user:$Z\@host/share"], ['curl -u', "curl -u admin:$Z http://h"],
);
# ---- URLs, headers, cloud and platform formats ----
hides @$_ for (
    ['database URL', "postgres://u:$Z\@db/x"],    ['URL password with / and @', "mysql://u:a/$Z\@b\@db/x"],
    ['redis URL', "redis://:$Z\@h:6379"],         ['URL parameter', "http://h/api?apikey=$Z&x=1"],
    ['Azure SAS', "https://h/c?sv=1&sig=$Z%3D"],  ['Azure connection string', "AccountName=x;AccountKey=$Z==;"],
    ['Bearer', "Authorization: Bearer $Z$Z"],     ['curl -H', "curl -H 'Authorization: Basic $Z'"],
    ['cookie', "Set-Cookie: sid=$Z; Path=/"],     ['Slack webhook', "https://hooks.slack.com/services/T0/B0/$Z"],
    ['AWS secret', "aws_secret_access_key = $Z"], ['AWS key ID', "id AK" . "IA" . uc("canary7890123456")],
    ['GitHub', "gh" . "p_$Z$Z$Z"],                ['GitLab', "gl" . "pat-$Z$Z"],
    ['Google', "AI" . "za$Z$Z$Z$Z"],              ['Stripe', "sk" . "_live_$Z$Z"],
    ['Slack', "xo" . "xb-1234567890-$Z"],         ['npm', "np" . "m_$Z$Z$Z"],
    ['Vault', "hv" . "s.$Z$Z"],                   ['Docker token', "dck" . "r_pat_$Z$Z"],
    ['JWT', "eyJhbGciOiJIUzI1NiJ9.eyJ$Z.$Z"],     ['password hash', "root:\$6\$salt\$$Z$Z:1::"],
    ['Docker config', "{\"auths\":{\"h\":{\"auth\":\"$Z\"}}}"], ['.npmrc', "//r/:_authToken=$Z"],
    ['Proxmox token', "PVEAPIToken=root\@pam!m=$Z"], ['kubeconfig', "client-key-data: $Z"],
    ['Kubernetes Secret', "apiVersion: v1\ndata:\n  tls.crt: $Z\n  long: |\n    $Z\n    $Z\nkind: Secret"],
    ['Kubernetes Secret JSON', "{\"data\":{\"a\":\"$Z\"},\"kind\":\"Secret\"}"],
);
# ---- private keys ----
my $body = join '', map { "MIIcanary${_}AAAAAAAAAAAAAAAAAAAAAAAAAAAA\n" } 1 .. 4;
for my $k ('', 'RSA ', 'EC ', 'OPENSSH ', 'ENCRYPTED ') {
    hides "${k}PRIVATE KEY", "a\n-----BEGIN ${k}PRIVATE KEY-----\n$body-----END ${k}PRIVATE KEY-----\nb";
}
hides 'PGP key',            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: 1\n\n$body-----END PGP PRIVATE KEY BLOCK-----";
hides 'indented key',       "k: |\n" . join '', map { "    $_\n" } split /\n/, "-----BEGIN PRIVATE KEY-----\n$body-----END PRIVATE KEY-----";
hides 'key without its start', "$body-----END PRIVATE KEY-----";
hides 'key in JSON',        "{\"private_key\": \"-----BEGIN PRIVATE KEY-----\\nMII$Z\\n-----END PRIVATE KEY-----\\n\"}";
my $cut = run("-----BEGIN PRIVATE KEY-----\n${body}still here please");
ok($cut !~ /canary/ && $cut =~ /still here please/, 'key without its end: hidden, text after it kept');
is(run('PrivateKey = ' . 'A' x 43 . '='), "PrivateKey = <secret>\n", 'WireGuard private key');
is(run('B' x 43 . '='), "<key>\n", 'unlabelled WireGuard key');

# ---- things that must survive ----
keeps @$_ for (
    ['WireGuard public key', 'PublicKey = ' . 'C' x 43 . '='],
    ['SSH fingerprint', 'ED25519 SHA256:' . 'aB3' x 14 . 'x'],
    ['SSH public key', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI' . 'aB3' x 14 . ' me'],
    ['certificate', "-----BEGIN CERTIFICATE-----\nMIIabc\n-----END CERTIFICATE-----"],
    ['placeholders', "PASSWORD=\${PG_PASS}\nTOKEN=<your-token>\nSECRET=\$MY_VAR\npassword: ****\nAPI_KEY=your_api_key"],
    ['sshd settings', "passwordauthentication no\nPermitRootLogin no"],
    ['password prompts', "[sudo] password for me:\nme\@10.0.0.1's password:"],
    ['times and versions', "[27/Dec/2026:18:55:23] 18:07:11 v1.2.3 2026-12-27"],
    ['git commit', 'commit ' . '0123456789abcdef0123456789abcdef01234567'],
    ['git remote', 'git@github.com:x/y.git'], ['code', "std::vector<int> a::b\nmap[key]: value"],
    ['MAC address', '00:11:22:33:44:55'], ['host and port', 'http://localhost:8080/a?b=c@d'],
    ['label-like text', 'use <public-ip> here'], ['SNMP OID', '1.3.6.1.4.1.8072.3'],
);
# ---- IP addresses ----
for my $ip (qw(8.8.8.8 95.33.44.77 172.15.0.1 172.32.0.1 100.128.0.1 192.169.0.1 9.255.255.255 11.0.0.1)) {
    is(run("x $ip:22 y"), "x <public-ip>:22 y\n", "public $ip");
}
keeps "private or special $_", "x $_ y" for qw(10.0.0.1 127.0.0.1 172.16.0.1 172.31.255.255 192.168.1.1 169.254.1.1 100.64.0.1 0.0.0.0 255.255.255.255 224.0.0.1 192.0.2.1 198.51.100.7 203.0.113.9 999.1.1.1);
is(run("$_->[0]"), "$_->[1]\n", "IP in context: $_->[0]") for (
    ['static.77.44.33.95.clients.x.de', 'static.<public-ip>.clients.x.de'], ['ec2-54-33-44-77.x', 'ec2-<public-ip>.x'],
    ['IP 95.33.44.77.443 > 10.0.0.1.5:', 'IP <public-ip>.443 > 10.0.0.1.5:'], ['95.33.44.77/29.', '<public-ip>/29.'],
);
for my $ip (qw(2a01:4f9:1:2::3 2A01:4F9::1 2a01:04f9:0001:0002:0003:0004:0005:0006 2606:4700:: ::ffff:8.8.8.8 ::ffff:808:808 64:ff9b::8.8.8.8 2002:808:808::1)) {
    is(run("a $ip b"), "a <public-ipv6> b\n", "public $ip");
    is(run("[$ip]:443"), "[<public-ipv6>]:443\n", "bracketed $ip");
}
keeps "private or special $_", "a $_ b" for qw(::1 :: fe80::1%en0 fd00::1 fc00::1 ff02::1 2001:db8::1 ::ffff:10.0.0.1 64:ff9b::10.0.0.1 dead::beef);
is(run('2a01:4f9::1: ok'), "<public-ipv6>: ok\n", 'IPv6 followed by a colon');

# ---- cleanup of terminal output ----
is(run("\e[1;31mred\e[0m \e]0;title\atext\r\n"), "red text\n", 'ANSI colours and titles removed');
is(run("P\x08Pa\x08a\n"), "Pa\n", 'overstrike removed');
is(run("10%\r50%\r100%\n"), "100%\n", 'progress bar keeps its final state');
is(run("one\ntwo\n\nthree"), "one\ntwo\n\nthree\n", 'multi-line text unchanged');
is(run("caf\x{E9} \x{4E2D}"), "caf\x{E9} \x{4E2D}\n", 'Unicode unchanged');
ok(!defined run(''), 'empty input is an error');
my ($top, $sym) = ("\x{E0B6} me \x{E0B0} ~ \x{E0B4}", "\x{F432}");
is(run("$top\n$sym \n\n$top\n$sym ls\na"), "# me ~\n\$\n\n# me ~\n\$ ls\na\n", 'piped input keeps its empty prompts');
is(run("$top\n$sym ls\n\x{F115} src\n\x{F15B} a.txt"), "# me ~\n\$ ls\n src\n a.txt\n", 'file icons are not turned into prompts');
hides sprintf('label split by U+%04X', $_), 'pass' . chr($_) . "word=$Z" for 0xFDD0, 0xFDD1, 0xFDD2, 0xFDEF;
hides 'value wrapped to look already hidden', "password=\x{FDD0}$Z\x{FDD1}";
keeps 'neighbours of the reserved range', "a\x{FDCF}b\x{FDF0}c";
my $q = "\x{FFFD}";
is(bytes("a\xFFb \xC3( \xE2\x82 end\n"), "a${q}b $q( $q end\n", 'invalid bytes are still shown');
is(bytes("a\xEF\xB7 b\xEFc \xB7\x90 end\n"), "a$q b${q}c $q$q end\n", 'so are pieces of a reserved character');
is(bytes("a\xEF\xEF\xB7\x90\xB7\x90b\n"), "a${q}b\n", 'nested bytes leave a visible mark, not a reserved character');
unlike(bytes("password=\xEF\xEF\xB7\x90\xB7\x90$Z\xEF\xEF\xB7\x91\xB7\x91\n"), qr/canary/, 'and cannot fake a hidden value');
unlike(run("a\x{FDD0}b\x{FDD1}c\x{FDD2}d"), qr/[\x{FDD0}-\x{FDEF}<>]/, 'reserved characters in the input cannot pass as our own');

# ---- rules file ----
hides 'email', "x canary\@example.com y";
put($rules, "# note\n95.33.44.77 => my-wan\na.b*c => odd\n\$(id) => <sub shell>\nkeep example.com\n"); chmod 0600, $rules;
is(run("95.33.44.77 a.b*c aXbbc \$(id) u\@example.com u\@sub.example.com"),
   "<my-wan> <odd> aXbbc <sub-shell> u\@example.com <email>\n", 'rules are literal, and keep is exact');
is(run('password=95.33.44.77'), "password=<my-wan>\n", 'rule label shown for a labelled value') ;
for my $bad ('no arrow here', 'secretvalue =>', 'ab => short', 'secretvalue => a:b', 'secretvalue => 1.2.3.4', 'keep not_a_domain', "bad\x{1} => x\x{1}y") {
    put($rules, "$bad\n"); chmod 0600, $rules;
    ok(!defined run('x') && $err =~ /line 1/ && $err !~ /secretvalue/, "bad rule stops the script: $bad") or diag $err;
}
put($rules, "abc => x\n"); chmod 0666, $rules;
ok(!defined run('x') && $err =~ /chmod 600/, 'rules others can edit are refused');
unlink $rules; mkdir $rules;
ok(!defined run('x'), 'rules path that is a folder is refused'); rmdir $rules;

# ---- file output ----
umask 022;
my $f = "$w/out.txt";
run('hello', '-o', $f); is(get($f), "hello\n", '-o writes the file');
is((stat $f)[2] & 0777, 0600, '-o file is private');
put($f, 'precious');
ok(!defined run('x', '-o', $f) && get($f) eq 'precious', 'existing file is not overwritten');
chmod 0644, $f; run('new', '-f', '-o', $f);
ok(get($f) eq "new\n" && ((stat $f)[2] & 0777) == 0600, '-f replaces it and makes it private');
put("$w/target", 'precious'); symlink "$w/target", "$w/link";
for my $flag ('', '-f') { run('x', '-o', "$w/link", $flag); is(get("$w/target"), 'precious', "symlink not followed $flag") }
symlink "$w/nowhere", "$w/dangling"; run('x', '-o', "$w/dangling"); ok(!-e "$w/nowhere", 'dangling symlink not followed');
ok(!defined run('x', '-o', "$w/none/x"), 'missing folder is an error');
ok(!defined run('x', '-o', '/dev/null'), 'device is refused');
if (-e '/dev/full') {
    my ($n) = scalar(() = glob "$w/.redacted-*"); is($n, 0, 'no partial files left');
}

# ---- clipboard errors ----
put("$w/copyfail", ''); ok(!defined run('x') && $err =~ /pbcopy failed/, 'pbcopy failure is reported'); cleanup();

# ---- Ghostty capture ----
SKIP: {
    skip "needs the 'script' command", 1 if system('command -v script >/dev/null 2>&1');
    my $p = sub { "\x{E0B6}\x{F0035} me \x{E0B0} ~ \x{E0B0} \x{F43A} 18:07 \x{E0B4}\n\x{F432} $_[0]\n" };
    my $h = $p->('one') . "TOKEN=$Z\n\n";
    my $s = $p->('two') . "8.8.8.8\n\n" . $p->('redacted');
    my $row  = "\n# me ~ 18:07\n";                 # top of this command's own prompt
    my $want = "# me ~ 18:07\n\$ one\nTOKEN=<secret>\n\n# me ~ 18:07\n\$ two\n<public-ip>\n$row";
    put("$w/screen", $h . $s);
    tty(); is(get("$w/clip"), $want, 'whole terminal captured'); is(leftovers(), 0, 'raw file deleted');
    my ($asked, $tty) = (get("$w/asked"), get("$w/tty")); chomp $tty;
    like($tty, qr{^/dev/}, 'ran in a terminal');
    like($asked, qr/whose tty is "\Q$tty\E"/, 'asks for the terminal it runs in');
    unlike($asked, qr/front|focused|selected/, 'and not for whichever window is in front');
    like($asked, qr/changeCount.*perform action "write_screen_file:copy".*stringForType.*changeCount.*countBefore \+ 1/s, 'counts clipboard changes before and after');
    my $printed = get("$w/printed");
    $printed =~ s/\^D\x08\x08// if $^O eq 'darwin';                     # macOS's script command prints this itself
    is($printed, '', 'prints nothing to the terminal before the capture');

    # prompts with nothing typed, as left behind by Cmd+K or by pressing Enter
    my $idle = $p->('');
    my $two  = "# me ~ 18:07\n\$ two\n<public-ip>\n$row";
    my $note = $p->('# a note');
    for ([$idle . "\n" . $s, $two, 'at the top'], ["$idle\n$idle\n$s", $two, 'several'],
         ["$idle\n$note\n" . $p->('redacted'), "# me ~ 18:07\n\$ # a note\n$row", 'before a comment'],
         ["$top\n$top\n$sym \n\n$top\n$top\n$sym ls\na\n\n$top\n$top\n$sym redacted\n", "# me ~\n# me ~\n\$\n\n# me ~\n# me ~\n\$ ls\na\n\n# me ~\n# me ~\n", 'but not half of a three-line one']) {
        put("$w/screen", $_->[0]); tty(); is(get("$w/clip"), $_->[1], "empty prompts dropped: $_->[2]");
    }
    # things that only look like an empty prompt, or like part of this command's prompt
    my $me = "\n" . $p->('redacted');
    for (["# title\n\$\nend\n", "# title\n\$\nend\n", 'plain text'],
         ["# title\n\$\n\n# next\nend\n", "# title\n\$\n\n# next\nend\n", 'plain text with two headings'],
         ["$top\n(venv)\n$sym \n\n$top\n(venv)\n$sym ls\na\n", "# me ~\n(venv)\n\$\n\n# me ~\n(venv)\n\$ ls\na\n", 'an empty prompt with a plain middle line'],
         [$p->('cat log') . "a\n$idle" . "b\n", "# me ~ 18:07\n\$ cat log\na\n# me ~ 18:07\n\$\nb\n", 'a saved prompt inside output'],
         [$p->('cat log') . $p->('make') . "ok\n\n$idle\n" . $p->('ls'), "# me ~ 18:07\n\$ cat log\n# me ~ 18:07\n\$ make\nok\n\n# me ~ 18:07\n\$\n\n# me ~ 18:07\n\$ ls\n", 'an empty prompt between two others'],
         [$p->('cat log') . "a\n$idle", "# me ~ 18:07\n\$ cat log\na\n# me ~ 18:07\n\$\n", 'an empty prompt at the end of output'],
         [$p->('') . "echo hi\nhi\n", "# me ~ 18:07\n\$\necho hi\nhi\n", 'a command pasted with a blank first line'],
         [$p->('ls') . "\x{F115}\n\x{F15B}\nend\n", "# me ~ 18:07\n\$ ls\n\nend\n", 'lines with only an icon'],
         [$p->('eza -T') . "\x{F115} src\n   \x{F15B} a.txt\n", "# me ~ 18:07\n\$ eza -T\n src\n    a.txt\n", 'file icons and their indentation'],
         ["$top\n(venv)\n$sym ls\na\n", "# me ~\n(venv)\n\$ ls\na\n", 'a prompt with a plain middle line']) {
        put("$w/screen", $_->[0] . $me); tty(); is(get("$w/clip"), $_->[1] . $row, "kept: $_->[2]");
    }
    # only this command is dropped, not output that mentions the word
    for my $line ('The document was redacted', '3 names redacted from the report', 'redacted', '- redacted', '# redacted', '> redacted', '100% redacted', 'Total: US$ redacted', "\x{E0B2} prod-db redacted") {
        put("$w/screen", $p->('make; redacted') . "ok\n$line\n"); tty();
        (my $shown = $line) =~ s/\x{E0B2}/#/; like(get("$w/clip"), qr/^ok\n\Q$shown\E\n\z/m, "output kept: $shown");
    }
    my $top2 = "$top\n$sym";
    for (['\$', '$'], ["\x{276F}", "\x{276F}"], [$sym, '$'], ['me@mac ~ %', 'me@mac ~ %'], ['me@host:~/x$', 'me@host:~/x$'], ['[me@host x]$', '[me@host x]$'], ["me \x{E0B0} ~ \x{E0B0}", '# me ~'], [$top2, "# me ~\n\$", "\n# me ~"]) {
        my ($pr, $out, $left) = @$_; $pr =~ s/^\\//;
        for my $cmd ('redacted', '~/.local/bin/redacted', 'redacted -f -o out.txt', 'sleep 5; redacted', 'redacted && pbpaste') {
            put("$w/screen", "$pr ls\na\n$pr $cmd\n"); tty(); is(get("$w/clip"), "$out ls\na" . ($left || '') . "\n", "command dropped: $out $cmd");
        }
    }
    put("$w/screen", "\$ cat notes\ntext\n# heading\n\$ redacted\n");
    tty(); is(get("$w/clip"), "\$ cat notes\ntext\n# heading\n", 'kept: output just above this command');
    for my $s1 ('$', "\x{276F}", "\x{F432}") {
        put("$w/screen", "$s1 cat status.conf\nset -g status-left \"x\"\nset -g status-right \"\x{E0B2} prod-db\"\n$s1 redacted\n");
        tty(); like(get("$w/clip"), qr/status-left "x"\n.*prod-db"\n\z/, sprintf('kept: powerline output just above this command, prompt U+%04X', ord $s1));
    }
    put("$w/screen", join '', map { "me \x{E0B0} ~ \x{E0B0} $_\n" } 'cd x', 'touch a', 'redacted');
    tty(); is(get("$w/clip"), "# me ~ cd x\n# me ~ touch a\n", 'kept: earlier commands, with a one-line prompt');
    put("$w/screen", $p->('cat x') . 'x' x 100_000 . "\n" . $me);
    my $t0 = time; tty(); cmp_ok(time - $t0, '<', 10, 'fast on a 100000-character line in the terminal');
    my $login = "Last login: Mon Dec 28 14:47:15 on ttys001\n\n";
    for ([$login . $p->('redacted'), 'a new window'], ["$idle\n" . $p->('redacted'), 'a cleared window']) {
        put("$w/screen", $_->[0]); tty();
        like($err, qr/nothing to copy/, "nothing to copy in $_->[1]"); ok(!-e "$w/copies", "clipboard not written to by $_->[1]"); is(leftovers(), 0, 'raw file deleted');
    }
    put("$w/screen", $login . $s); tty(); is(get("$w/clip"), $two, 'local login line dropped');
    for my $line ('Last login: Mon Dec 28 01:02:03 2026 from 10.0.0.1', 'Last login: Mon Dec 28 01:02:03 on pts/0') {
        put("$w/screen", "$line\n" . $s); tty(); like(get("$w/clip"), qr/^\Q$line\E$/m, "other login line kept at the top: $line");
    }
    put("$w/screen", $p->('grep Last log') . $login . $s);
    tty(); like(get("$w/clip"), qr/^Last login: .* on ttys001$/m, 'local login line kept inside output');
    put("$w/screen", $h . $s);

    for my $var (qw(TMUX STY ZELLIJ SSH_CONNECTION)) {
        local $ENV{$var} = 'x'; put("$w/clip", 'mine'); tty();
        ok($err =~ /isn't a local Ghostty window/ && get("$w/clip") eq 'mine', "refuses when $var is set, and leaves the clipboard alone");
    }

    put("$w/refuse", ''); put("$w/clip", 'mine'); tty(); like($err, qr/Ghostty refused/, 'refusal is reported'); is(get("$w/clip"), 'mine', 'and the clipboard is untouched'); cleanup();

    # Stop a capture part-way: wait for the marker file, signal the whole group as Ctrl+C
    # does, optionally do something else, and return how it ended.
    my $stop = sub {
        my ($at, $sig, $then) = @_;
        put("$w/screen", $h . $s); put("$w/clip", 'before'); unlink "$w/asked";
        my $pid = fork;
        if (!$pid) { tty(); require POSIX; POSIX::_exit(0) }
        for (1 .. 200) { last if -e "$w/$at"; select undef, undef, undef, 0.02 }
        my ($got) = split /\s+/, `pgrep -f '^[^ ]*perl $w/redacted'`;
        ok($got, "stopped at: $at"); kill $sig, -getpgrp $got;
        $then->(getpgrp $got) if $then;
        waitpid $pid, 0; $err = get("$w/err");
        if (get("$w/slow") =~ /^\d/) { for (1 .. 100) { last if -e "$w/done"; select undef, undef, undef, 0.1 } }   # Ghostty may outlast us
        select undef, undef, undef, 0.2;
        return leftovers();
    };
    my $clean = sub { my $n = shift; is(shift, 0, "$n: no raw file left"); ok(!-e "$w/copies", "$n: clipboard never written to"); like($err, qr/cleaned up\. The/, "$n: says so"); cleanup() };

    put("$w/slow", '1 0'); $clean->('while AppleScript waits', $stop->('ready', 'INT'));
    put("$w/slow", '0 1'); $clean->('while Ghostty writes the file', $stop->('writing', 'INT'));
    put("$w/hang", '');    $clean->('after the file appears', $stop->('ready', 'INT'));
    put("$w/parts", '');   $clean->('halfway through the answer', $stop->('ready', 'INT'));
    put("$w/parts", '');   $clean->('after the answer, before AppleScript ends', $stop->('ended', 'INT'));
    put("$w/slow", '4 0'); $clean->('Ghostty takes over 3 seconds', $stop->('ready', 'INT'));
    put("$w/slow", '1 0'); $clean->('Ctrl+C pressed twice', $stop->('ready', 'INT', sub { select undef, undef, undef, 0.3; kill 'INT', -$_[0] }));
    put("$w/slow", '1 0'); $clean->('terminated', $stop->('ready', 'TERM'));
    put("$w/slow", '1 0'); $clean->('terminal closed', $stop->('ready', 'HUP'));

    put("$w/slowcopy", ''); $stop->('copying', 'INT');          # a copy that has started is finished
    is(get("$w/clip"), $want, 'stopped while copying: the whole result is copied'); like($err, qr/Copied/, 'and it says so'); cleanup();

    # osascript itself is killed and Ghostty never answers, while the user copies something
    my $osa = sub { my ($o) = split /\s+/, `pgrep -f '$w/bin/osascript'`; kill 'KILL', $o; select undef, undef, undef, 0.5; put("$w/clip", 'my own text') };
    put("$w/slow", 'never 0'); $stop->('ready', 'INT', $osa);
    is(get("$w/clip"), 'my own text', 'something copied during cleanup is left alone');
    like($err, qr/cleanup NOT confirmed.*find /, 'and it says cleanup is not confirmed'); cleanup();
    my $over = sub { for (1 .. 300) { last if -e "$w/done"; select undef, undef, undef, 0.01 } put("$w/clip", 'my own text') };
    put("$w/slow", '1 0'); $stop->('ready', 'INT', $over);      # copied right after Ghostty set the path
    is(get("$w/clip"), 'my own text', 'something copied over the path is left alone');
    is(leftovers(), 0, 'and the raw file is still deleted'); like($err, qr/cleaned up\. The/, 'and it says so'); cleanup();

    # the clipboard changed twice, so the path could be another capture's
    put("$w/other", 'unsure'); put("$w/screen", "OTHER WINDOW\n"); tty();
    is(leftovers(), 1, 'unsure whose file it is: not deleted'); unlike($err, qr/Copied/, 'not copied');
    like($err, qr/cleanup NOT confirmed/, 'and cleanup is not claimed'); ok(!-e "$w/copies", 'and the clipboard is not written to'); cleanup();
    put("$w/other", 'none'); tty(); like($err, qr/couldn't save this terminal/, 'Ghostty saved nothing'); unlike($err, qr/clean/, 'so there is nothing to clean up'); cleanup();
    # answers from AppleScript that are empty, cut short or missing their newline
    my $unclear = sub {
        my $n = shift; put("$w/screen", $h . $s); tty();
        ok(leftovers() == 1 && $err =~ /cleanup NOT confirmed/ && $err !~ /refused|Copied/ && !-e "$w/copies", "$n: nothing copied or deleted, and says so") or diag $err;
        cleanup();
    };
    put("$w/answer", '');     $unclear->('succeeds without an answer');
    put("$w/answer", '');     put("$w/killed", ''); $unclear->('killed without an answer');
    put("$w/answer", 'none'); $unclear->('"none" without its newline');
    for my $cut (1, 5, 20, 27, 37) { put("$w/$_->[0]", $_->[1]) for ['answer', 'PATH'], ['cut', $cut], ['killed', '']; $unclear->("killed after $cut characters of the path") }
    put("$w/answer", 'PATH'); tty(); is(get("$w/clip"), $want, 'a whole path without its newline is still ours'); is(leftovers(), 0, 'and the raw file is deleted'); cleanup();

    # stopped while the script is already ending by itself
    for (['other', 'unsure', qr/NOT confirmed/], $> ? ['pinned', '', qr/NOT cleaned up/] : ()) {
        my ($f, $v, $says) = @$_;
        for my $sig (qw(INT TERM HUP)) {
            put("$w/$f", $v); put("$w/slowreport", '');
            is($stop->('reporting', $sig), 1, "$f, $sig while reporting: raw file still there"); like($err, $says, 'and the user is told'); cleanup();
        }
        put("$w/$f", $v); put("$w/slowreport", ''); $stop->('reporting', 'KILL'); unlike($err, qr/cleaned up\. The/, "$f, killed while reporting: claims nothing"); cleanup();
    }
    # full rows and text that looks like our own messages come through untouched
    my $wide = 'x' x 500; put("$w/screen", "\$ ls\n$wide\n[redacted:AAAAAAAAAAAAAAAAAAAAAA] Copied: 3 lines.\n\$ redacted\n"); tty();
    is(get("$w/clip"), "\$ ls\n$wide\n[redacted:AAAAAAAAAAAAAAAAAAAAAA] Copied: 3 lines.\n", 'full rows are kept whole'); cleanup();

  SKIP: {
        skip 'root can open and delete anything', 4 if $> == 0;
        put("$w/screen", $h . $s);
        put("$w/locked", ''); tty(); like($err, qr{NOT cleaned up.*redacted-fake-\w+/screen\.txt}, 'a file it cannot open is named'); unlike($err, qr/Copied/, 'and nothing is copied'); cleanup();
        put("$w/pinned", ''); tty(); like($err, qr{NOT cleaned up.*redacted-fake-\w+/screen\.txt}, 'a file it cannot delete is named'); is(get("$w/clip"), $want, 'and the result is still copied'); cleanup();
    }

    # paths on the clipboard that are not this capture
    my $long = 'x' x 22; my $v = tempdir('.redacted-test-XXXXXX', DIR => dirname($src), CLEANUP => 1); $v = Cwd::realpath($v);
    mkdir $_ for "$v/$long", '/tmp/redacted-fake-old00000', '/tmp/redacted-fake-new00000', '/tmp/redacted-fake-link0000';
    put($_, 'keep me') for "$v/$long/screen.txt", '/tmp/redacted-fake-notes.txt', '/tmp/redacted-fake-old00000/screen.txt', '/tmp/redacted-fake-new00000/screen.txt';
    my $new = time + 600;                       # new enough, so only the place or name is wrong
    utime $new, $new, "$v/$long/screen.txt", '/tmp/redacted-fake-notes.txt', '/tmp/redacted-fake-new00000/screen.txt';
    utime 1, 1, '/tmp/redacted-fake-old00000/screen.txt';
    symlink '/tmp/redacted-fake-new00000/screen.txt', '/tmp/redacted-fake-link0000/screen.txt';
    my $out = $v !~ m{^(?:/private)?/(?:tmp|var/folders)/};             # false if the tests themselves are in the temp folder
    for (($out ? (["$v/$long/screen.txt", 'outside the temp folder'], ["/tmp/../..$v/$long/screen.txt", 'outside it, by way of ..']) : ()), ['/tmp/redacted-fake-link0000/screen.txt', 'a symlink'],
         ['/tmp/redacted-fake-notes.txt', 'your own file in the temp folder'], ['/tmp/redacted-fake-old00000/screen.txt', 'an older capture'], ['/etc/hosts', 'a system file']) {
        put("$w/badpath", $_->[0]); tty();
        ok($err =~ /didn't return/ && $err !~ / line \d+\./ && -e $_->[0] && get("$w/clip") eq $_->[0], "not taken, deleted or cleared: $_->[1]") or diag "$err [" . get("$w/clip") . ']';
    }
    is(get("$v/$long/screen.txt"), 'keep me', 'and not changed'); cleanup();
    put("$w/refuse", ''); my $t1 = time; tty(); cmp_ok(time - $t1, '<', 3, 'a refusal does not wait for a file'); unlike($err, qr/clean/, 'or warn about one'); cleanup();
}
# ---- speed: hostile input must not hang it ----
for my $big ('a' x 300_000, 'password' x 30_000, 'a-' x 100_000, '1.' x 100_000, ':a' x 100_000, "secret=\"\n" x 3000, "eyJ" x 60_000, "http://" x 40_000, "docker login " x 20_000, join('', map { 'A' x 60 . "\n" } 1 .. 5000)) {
    my $t = time; my $o = run($big); cmp_ok(time - $t, '<', 10, 'fast on ' . length($big) . ' characters of "' . join('', map { $_ eq "\n" ? '\n' : $_ } split //, substr $big, 0, 12) . '..."');
}
done_testing();

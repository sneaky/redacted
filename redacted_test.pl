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

my $src = $ARGV[0] || dirname(__FILE__) . '/redacted.pl';
open my $in, '<', $src or die "can't read $src: $!\n";
my $code = do { local $/; <$in> };
my $w = tempdir('redacted-test-XXXXXX', TMPDIR => 1, CLEANUP => 1);
mkdir "$w/$_" for qw(bin home home/.config home/.config/redacted);
$code =~ s{my \$BIN = '/usr/bin'}{my \$BIN = '$w/bin'} or die "can't find \$BIN in $src\n";
put("$w/redacted", $code);
put("$w/bin/pbcopy",  "#!/bin/sh\n[ -e $w/copyfail ] && { cat >/dev/null; exit 1; }\ncat > $w/clip\n");
put("$w/bin/pbpaste", "#!/bin/sh\ncat $w/clip\n");
put("$w/bin/osascript", <<"SH");
#!/bin/sh
[ -e $w/refuse ] && exit 1
if [ -e $w/badpath ]; then cat $w/badpath > $w/clip; exit 0; fi
d=\$(mktemp -d /tmp/redacted-fake.XXXXXX)
case "\$2" in *write_screen*) cp $w/screen \$d/f;; *) cp $w/history \$d/f;; esac
printf %s "\$d/f" > $w/clip
[ -e $w/failafter ] && exit 1
if [ -e $w/hang ]; then echo x > $w/ready; sleep 2; fi
exit 0
SH
chmod 0755, map { "$w/$_" } qw(redacted bin/pbcopy bin/pbpaste bin/osascript);
$ENV{HOME} = "$w/home";
delete @ENV{qw(TMUX SSH_CONNECTION)};
my $rules = "$w/home/.config/redacted/rules";
my $err = '';

sub put { my ($f, $s) = @_; open my $o, '>', $f or die "$f: $!"; binmode $o; print {$o} encode('UTF-8', $s); close $o }
sub get { my $f = shift; open my $i, '<', $f or return ''; local $/; my $s = <$i>; decode('UTF-8', defined $s ? $s : '') }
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
    my $rc = $^O eq 'darwin' ? system("script -q /dev/null $c > $w/err 2>&1 < /dev/null")
                             : system("script -qec '$c' /dev/null > $w/err 2>&1 < /dev/null");
    $err = get("$w/err");
    return $rc;
}
sub leftovers { my @f = glob '/tmp/redacted-fake.*'; return scalar @f }
sub cleanup   { system 'rm -rf /tmp/redacted-fake.*'; unlink map { "$w/$_" } qw(refuse badpath failafter hang ready copyfail) }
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
    my $want = "# me ~ 18:07\n\$ one\nTOKEN=<secret>\n\n# me ~ 18:07\n\$ two\n<public-ip>\n";
    put("$w/history", $h); put("$w/screen", $s);
    tty(); is(get("$w/clip"), $want, 'screen and scrollback joined'); is(leftovers(), 0, 'raw files deleted');
    put("$w/screen", $h . $s);
    tty(); is(get("$w/clip"), $want, 'no duplicate when the screen includes scrollback'); is(leftovers(), 0, 'raw files deleted');
    put("$w/refuse", ''); tty(); like($err, qr/Ghostty refused/, 'refusal is reported'); cleanup();

    put("$w/failafter", ''); tty();
    is(leftovers(), 0, 'raw file deleted after an error'); is(get("$w/clip"), '', 'clipboard cleared after an error'); cleanup();

    my $v = tempdir('.redacted-test-XXXXXX', DIR => dirname($src), CLEANUP => 1);
    $v = Cwd::realpath($v); put("$v/real", 'keep me'); symlink "$v/real", '/tmp/redacted-fake.link';
    for my $path ("$v/real", "/tmp/..$v/real", '/etc/hosts', '/tmp/redacted-fake.link', '/tmp/../etc/hosts') {
        put("$w/badpath", $path); tty();
        like($err, qr/didn't return/, "refuses to read $path");
    }
    is(get("$v/real"), 'keep me', 'file outside the temp folder untouched'); ok(-l '/tmp/redacted-fake.link', 'symlink untouched'); cleanup();

    put("$w/hang", '');
    if (my $pid = fork) {
        for (1 .. 100) { last if -e "$w/ready"; select undef, undef, undef, 0.05 }
        my $got = `pgrep -f '^[^ ]*perl $w/redacted'`; kill 'TERM', grep { $_ } split /\s+/, $got;
        waitpid $pid, 0; is(leftovers(), 0, 'raw file deleted when interrupted'); isnt($got, '', 'the interrupt really happened');
    } else { tty(); require POSIX; POSIX::_exit(0) }
    cleanup();
}
# ---- speed: hostile input must not hang it ----
for my $big ('a' x 300_000, 'password' x 30_000, 'a-' x 100_000, '1.' x 100_000, ':a' x 100_000, "secret=\"\n" x 3000, "eyJ" x 60_000, "http://" x 40_000, "docker login " x 20_000, join('', map { 'A' x 60 . "\n" } 1 .. 5000)) {
    my $t = time; my $o = run($big); cmp_ok(time - $t, '<', 10, 'fast on ' . length($big) . ' characters of "' . join('', map { $_ eq "\n" ? '\n' : $_ } split //, substr $big, 0, 12) . '..."');
}
done_testing();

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
use MIME::Base64 qw(encode_base64);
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
    ['host and port', 'http://localhost:8080/a?b=c@d'],
    ['label-like text', 'use <public-ip> here'], ['SNMP OID', '1.3.6.1.4.1.8072.3'],
);
# ---- exact results: what each rule hides, and what it leaves around it ----
sub exact { my ($name, $in, $out) = @_; is(run($in), "$out\n", $name) }
my ($h32, $n32, $h64) = ('0a1b2c3d4e5f60718293a4b5c6d7e8f9', 'f9e8d7c6b5a493827160f5e4d3c2b1a0', '3f9a1c7e' x 8);
my ($mix, $id) = ('k9Tz4QmW7xPb2RnV8cYd3HsL6gJf5EaU', '8a6b1c2d-3e4f-4a5b-8c7d-9e0f1a2b3c4d');
my $lm  = 'aad3b435b51404eeaad3b435b51404ee';
my $pem = sub { my $k = shift; "-----BEGIN $k-----\n" . "MIIfake${Z}fakefakefakefakefakefakefakefakefakefake\n" x 5 . "-----END $k-----\n" };
my ($b64key, $b64crt) = map { encode_base64($pem->($_)) } 'RSA PRIVATE KEY', 'CERTIFICATE';
(my $key1 = $b64key) =~ s/\n//g; (my $crt1 = $b64crt) =~ s/\n//g; (my $keyn = $b64key) =~ s/\n/\\n/g;
exact @$_ for (
    # Wazuh
    ['Wazuh client.keys', "001 opnsense any $h64\n!002 web 10.0.0.5/32 $h64", "001 opnsense any <key>\n!002 web 10.0.0.5/32 <key>"],
    ['the same, after a file name', "/var/ossec/etc/client.keys:003 db any $h64", '/var/ossec/etc/client.keys:003 db any <key>'],
    ['Wazuh key as base64', "Agent key information for '001' is:\n" . encode_base64("001 a any $h64", ''), "Agent key information for '001' is:\n<key>"],
    ['Wazuh password tool', "The password for user admin is $mix*.", 'The password for user admin is <secret>'],
    ['kept: checksums', "$h64  file.iso\nsha256:$h64", "$h64  file.iso\nsha256:$h64"],
    ['kept: other base64', encode_base64('123 lines of plain text that is not an agent key at all, just words and more words here', ''), encode_base64('123 lines of plain text that is not an agent key at all, just words and more words here', '')],
    # qBittorrent and trackers
    ['qBittorrent password hash', 'WebUI\Password_PBKDF2="@ByteArray(AbCdEfGhIjKlMnOpQrStUw==:' . 'Zm9vYmFy' x 10 . '==)"', 'WebUI\Password_PBKDF2="@ByteArray(<password-hash>)"'],
    ['kept: other ByteArray', 'State="@ByteArray(\0\0\0\xff)"', 'State="@ByteArray(\0\0\0\xff)"'],
    ['qBittorrent temporary password', "A temporary password is provided for this session: $mix", 'A temporary password is provided for this session: <secret>'],
    ['tracker keys', "https://t.example/dl?id=1&passkey=$mix&x=1 https://t.example/dl?authkey=$mix https://t.example/rss?rsskey=$mix", 'https://t.example/dl?id=1&passkey=<secret>&x=1 https://t.example/dl?authkey=<secret> https://t.example/rss?rsskey=<secret>'],
    ['tracker key in the path', "https://t.example/a/$mix/announce https://t.example/$h32/announce.php https://t.example/announce/$mix", 'https://t.example/a/<token>/announce https://t.example/<token>/announce.php https://t.example/announce/<token>'],
    ['kept: other URLs', 'udp://t.example:1337/announce https://blog.example/some-long-article-name-2026/page', 'udp://t.example:1337/announce https://blog.example/some-long-article-name-2026/page'],
    # one-time codes and recovery codes
    ['one-time code seeds', "<otp_seed>JBSWY3DPEHPK3PXP</otp_seed>\ntotp_seed: JBSWY3DP\n\"totp\": \"JBSWY3DPEHPK3PXP\"", "<otp_seed><secret></otp_seed>\ntotp_seed: <secret>\n\"totp\": \"<secret>\""],
    ['Google Authenticator setup', "Your new secret key is: JBSWY3DPEHPK3PXP\nYour emergency scratch codes are:\n  12345678\n  23456789", "Your new secret key is: <secret>\nYour emergency scratch codes are:\n  <recovery-codes>"],
    ['kept: otp settings', "otp: enabled\notp: 123456", "otp: enabled\notp: 123456"],
    ['recovery codes', 'recovery_codes: abcd-1234, efgh-ijkl', 'recovery_codes: <recovery-codes>'],
    ['recovery codes in JSON', '{"backup_codes":["abcd-1234","efgh-5678"],"next":1}', '{"backup_codes":<recovery-codes>,"next":1}'],
    ['recovery codes in a list', "recovery_codes:\n- abcd-1234\n- efgh-ijkl\n- 1234-5678\nnext: value", "recovery_codes:\n<recovery-codes>\nnext: value"],
    ['recovery codes, numbered', "Backup codes\n\n 1. 1234 5678\n 2. 2345 6789\n\nKeep them safe", "Backup codes\n\n <recovery-codes>\n\nKeep them safe"],
    ['kept: notes about codes', "Recovery codes: saved in 1Password\nbackup codes: 10 remaining\nbackup keys are rotated weekly", "Recovery codes: saved in 1Password\nbackup codes: 10 remaining\nbackup keys are rotated weekly"],
    ['BitLocker and FileVault keys', "Password:\n  " . join('-', map { "12345$_" } 1 .. 8) . "\nRecovery key = 'ABCD-1234-EFGH-5678-IJKL-9012'", "Password:\n  <recovery-key>\nRecovery key = '<recovery-key>'"],
    ['kept: shorter numbers', '123456-234567 ABCD-1234-EFGH', '123456-234567 ABCD-1234-EFGH'],
    # private keys as base64
    ['base64 private key', "<prv>$key1</prv>\nTLS_B64=$key1", "<prv><private-key></prv>\nTLS_B64=<private-key>"],
    ['OPNsense key in another format', "<prv>TUlJRXZnfake$mix</prv>", '<prv><private-key></prv>'],
    ['the same, wrapped', "a\n${b64key}some_longer_line_after_it", "a\n<private-key>\nsome_longer_line_after_it"],
    ['the same, escaped', "{\"k\":\"$keyn\",\"n\":1}", '{"k":"<private-key>\\n","n":1}'],
    ['the same, after a certificate', 'bundle: ' . encode_base64($pem->('CERTIFICATE') . $pem->('PRIVATE KEY'), ''), 'bundle: <private-key>'],
    ['kept: base64 certificates', "<crt>$crt1</crt>\n${b64crt}end", "<crt>$crt1</crt>\n${b64crt}end"],
    # CrowdSec, Proxmox, Forgejo, OPNsense, Grafana
    ['CrowdSec enrollment', "cscli console enroll clz9fake0000abcd1234efgh5\nsudo cscli console enroll -e context --name vps clz9fake0000abcd1234efgh5 --overwrite", "cscli console enroll <token>\nsudo cscli console enroll -e context --name vps <token> --overwrite"],
    ['CrowdSec bouncer key', "API key for 'fw':\n\n   $mix\n\nPlease keep this key", "API key for 'fw':\n\n   <token>\n\nPlease keep this key"],
    ['kept: CrowdSec text', "cscli console enroll --help\ncscli console enroll <enroll-key>\ncscli console status\nThe API key for the demo\nwas rotated", "cscli console enroll --help\ncscli console enroll <enroll-key>\ncscli console status\nThe API key for the demo\nwas rotated"],
    ['Proxmox API token', "\x{2502} value        \x{2502} $id \x{2502}\n| value | $id |\nroot\@pam!mon=$id", "\x{2502} value        \x{2502} <token> \x{2502}\n| value | <token> |\nroot\@pam!mon=<token>"],
    ['Proxmox login ticket', "PVEAuthCookie=PVE:root\@pam:65A1B2C3::$mix== PVEVNC:65A1B2C3::$mix==", 'PVEAuthCookie=<cookie> <cookie>'],
    ['kept: UUIDs', "UUID=$id / ext4\nsmbios1: uuid=$id", "UUID=$id / ext4\nsmbios1: uuid=$id"],
    ['Forgejo token', 'Access token was successfully created: ' . substr($h64, 0, 40), 'Access token was successfully created: <token>'],
    ['OPNsense settings', "<apikeys><item><key>$mix$mix$mix</key></item></apikeys><ldap_bindpw>$mix</ldap_bindpw><rocommunity>$mix</rocommunity>", '<apikeys><item><key><secret></key></item></apikeys><ldap_bindpw><secret></ldap_bindpw><rocommunity><secret></rocommunity>'],
    ['SNMP communities', "rocommunity $mix 10.0.0.0/8\nsnmp-server community $mix RO", "rocommunity <secret> 10.0.0.0/8\nsnmp-server community <secret> RO"],
    ['kept: short XML keys', '<key>name</key><community>', '<key>name</key><community>'],
    ['Grafana tokens', 'gl' . "sa_${mix}_1a2b3c4d gl" . "c_$mix==", '<token> <token>'],
    # more labels, and passwords typed into commands
    ['auth cookies and PW', "auth_cookie: $mix\nPW = $mix", "auth_cookie: <secret>\nPW = <secret>"],
    ['short labels', "DB_PW=$mix\nX-Auth-Key: $mix\nqm set 300 --cipassword $mix", "DB_PW=<secret>\nX-Auth-Key: <secret>\nqm set 300 --cipassword <secret>"],
    ['more short labels', "db_pw = $mix\n\"pw\": \"$mix\"\nplink -pw $mix host", "db_pw = <secret>\n\"pw\": <secret>\nplink -pw <secret> host"],
    ['kept: pw in code and other words', 'const pw = get(kitty.pw); .pw = pw, pw useradd bob, kpw=1', 'const pw = get(kitty.pw); .pw = pw, pw useradd bob, kpw=1'],
    ['SQL password', "ALTER ROLE a WITH ENCRYPTED PASSWORD 'x''$mix y' VALID UNTIL 'z';", "ALTER ROLE a WITH ENCRYPTED PASSWORD <secret> VALID UNTIL 'z';"],
    ['netexec', "nxc smb 10.0.0.5 -u bob -p $mix 'two $mix' --shares", 'nxc smb 10.0.0.5 -u bob -p <secret> --shares'],
    ['evil-winrm', "evil-winrm -i 10.0.0.5 -u bob -p 'a $mix'\\''b $mix'", 'evil-winrm -i 10.0.0.5 -u bob -p <secret>'],
    ['ldapsearch', "ldapsearch -x -D cn=a -w $mix -b dc=b", 'ldapsearch -x -D cn=a -w <secret> -b dc=b'],
    ['xfreerdp', "xfreerdp /v:10.0.0.5 /u:bob /p:$mix /f", 'xfreerdp /v:10.0.0.5 /u:bob /p:<secret> /f'],
    ['smbclient', "smbclient //h/s -U bob%$mix -c ls\nsmbclient //h/s -U bob", "smbclient //h/s -U bob%<password> -c ls\nsmbclient //h/s -U bob"],
    ['redis-cli', "redis-cli -h h -a $mix ping", 'redis-cli -h h -a <secret> ping'],
    ['kept: -p and -w elsewhere', "mkdir -p /srv/data; ls -w 80; grep -a word file", "mkdir -p /srv/data; ls -w 80; grep -a word file"],
    # a new rule must not run on into the next secret
    ['a new label, then a command', "X-Auth-Key: $mix|mysql -u root -p$mix db", 'X-Auth-Key: <secret>|mysql -u root -p<secret> db'],
    ['a new option, then a command', "qm set 300 --cipassword $mix|sshpass -p $mix ssh h", 'qm set 300 --cipassword <secret>|sshpass -p <secret> ssh h'],
    ['a token or login ticket, then a label', 'gl' . "sa_${mix}_1a2b3c4d=password: $mix\nPVE:root\@pam:65A1B2C3::$mix===password: $mix", "<token>=password: <secret>\n<cookie>=password: <secret>"],
    ['a cached login hash, then a cookie', "\$DCC2\$10240#bob#$h32=Set-Cookie: sid=$mix", '$DCC2$<password-hash>=Set-Cookie: <cookie>'],
    ['a Kerberos hash joined to a password', "\$krb5asrep\$23\$bob\@CORP:$h32\$$h64:password=$mix\n\$krb5tgs\$23\$*svc\$CORP\$MSSQL/h:1433*\$$h32\$$h64:Cracked=Pass9\nmachine h login u password $mix(\$DCC2\$10240#bob#$h32", "\$krb5asrep\$<password-hash>:password=<secret>\n\$krb5tgs\$<password-hash>\nmachine h login u password <secret>"],
    ['a Kerberos hash joined to a command', "\$DCC2\$10240#bob#$h32=docker login -u me -p $mix\n\$DCC2\$10240#bob#$h32(mysql -u root -p$mix", "\$DCC2\$<password-hash>=docker login -u me -p <secret>\n\$DCC2\$<password-hash>(mysql -u root -p<secret>"],
    ['a Kerberos hash, then a label', "\$krb5tgs\$23\$*svc\$CORP\$x*\$$h32\$$h64|PASSWORD=$mix\"x$mix\"", '$krb5tgs$<password-hash>|PASSWORD=<secret>'],
    ['two joined labels', "password=$mix;token: $mix\nsshpass -p $mix;X-Auth-Key: $mix\nredis-cli -a $mix|recovery_codes: abcd-1234, efgh-5678", "password=<secret>;token: <secret>\nsshpass -p <secret>;X-Auth-Key: <secret>\nredis-cli -a <secret>|recovery_codes: <recovery-codes>"],
    ['a command inside $( )', "DB_PW=\$(mysql -u root -p$mix -e x)", 'DB_PW=<secret>(mysql -u root -p<secret> -e x)'],
    ['a password with | ; & in it is hidden whole', "password=ab|cd;ef&&gh(ij\nDB_PW=ab;docker|net&x\nredis-cli -a ab;cd|ef ping", "password=<secret>\nDB_PW=<secret>\nredis-cli -a <secret> ping"],
    ['kept: joined commands with no secret', "ls|docker ps;mysql -u root&&net use (redis-cli ping)", "ls|docker ps;mysql -u root&&net use (redis-cli ping)"],
    # Windows and Kerberos hashes
    ['SAM dump', "Administrator:500:$lm:${n32}:::\nbob:1001::${n32}:::\nCORP\\eve:1104:$lm:${n32}:::", "Administrator:500:<password-hash>:::\nbob:1001::<password-hash>:::\nCORP\\eve:1104:<password-hash>:::"],
    ['hash options, both halves', "x.py -hashes $lm:$n32 a\nx.py -hashes :$n32 a", "x.py -hashes <password-hash> a\nx.py -hashes :<password-hash> a"],
    ['NetNTLM', "bob::CORP:1122334455667788:$h32:0101000000000000$h64\nbob::HOST:" . 'a1' x 24 . ':' . 'b2' x 24 . ':1122334455667788', "bob::CORP:<password-hash>\nbob::HOST:<password-hash>"],
    ['Kerberos tickets and cached logins', "\$krb5tgs\$23\$*svc\$CORP\$x*\$$h32\$$h64 \$DCC2\$10240#bob#$h32", '$krb5tgs$<password-hash> $DCC2$<password-hash>'],
    ['Kerberos keys', "bob:aes256-cts-hmac-sha1-96:$h64", 'bob:aes256-cts-hmac-sha1-96:<key>'],
    ['kept: cipher names', 'aes256-ctr,aes128-gcm des-cbc: off', 'aes256-ctr,aes128-gcm des-cbc: off'],
    # MAC addresses
    ['MAC in every notation, one number', '00:50:56:ab:34:56 00-50-56-AB-34-56 0050.56ab.3456 0:50:56:ab:34:56 enx005056ab3456', '<mac-1> <mac-1> <mac-1> <mac-1> enx<mac-1>'],
    ['another MAC, another number', "net0: virtio=BC:24:11:AB:CD:EF,bridge=vmbr0\nnet1: virtio=BC:24:11:AB:CD:F0,bridge=vmbr1\nether bc:24:11:ab:cd:ef", "net0: virtio=<mac-1>,bridge=vmbr0\nnet1: virtio=<mac-2>,bridge=vmbr1\nether <mac-1>"],
    ['IPv6 built from a MAC', '00:50:56:12:34:56 fe80::250:56ff:fe12:3456%en0 fd12:3456:789a:1:250:56ff:fe12:3456/64', '<mac-1> fe80::<mac-1>%en0 fd12:3456:789a:1::<mac-1>/64'],
    ['MAC next to a label', 'mac:00:50:56:12:34:56 "src_mac":"00:50:56:12:34:56" at 00:50:56:12:34:56: ok', 'mac:<mac-1> "src_mac":"<mac-1>" at <mac-1>: ok'],
    ['MACs in firewall logs', 'MAC=00:50:56:12:34:56:02:aa:bb:cc:dd:ee:08:00 SRC=10.0.0.5', 'MAC=<mac-1>:<mac-2>:08:00 SRC=10.0.0.5'],
    ['MACs in DHCP IDs', '01:00:50:56:12:34:56 0100.5056.1234.56 00-01-00-01-2A-BB-CC-DD-00-50-56-12-34-56', '01:<mac-1> 01<mac-1> 00-01-00-01-2A-BB-CC-DD-<mac-1>'],
    ['MACs in longer IDs', '00:50:56:ff:fe:12:34:56 00:03:00:01:00:50:56:12:34:56', '<mac-1> 00:03:00:01:<mac-1>'],
    ['numbers carry on from cleaned text', "earlier <mac-3>\n00:50:56:12:34:56", "earlier <mac-3>\n<mac-4>"],
);
keeps @$_ for (
    ['broadcast and empty MACs', 'ff:ff:ff:ff:ff:ff 00:00:00:00:00:00 ffff.ffff.ffff FF-FF-FF-FF-FF-FF'],
    ['MD5 fingerprint', 'MD5:' . join ':', ('0a') x 16], ['SHA-1 fingerprint', join ':', ('AB') x 20], ['SHA-256 fingerprint', join ':', ('cd') x 32],
    ['times and dates', '12:34:56 2026-12-30T17:44:00 2026-12-30-17-44-00 1:2:3:4:5:6'],
    ['ordinary private IPv6', '2001:db8:12:34:56:78:9a:bc 2001:db8::12:34:56:78 fe80::1 fd00::1:2:3:4'],
    ['Docker and PCI IDs', '3f9a1c7e5b2d nginx 0000:00:1f.2'],
    ['serial numbers that are not disks', "Serial Number: 4096 (0x1000)\nSerial Number:\n    04:ab:cd:ef:01:23:45:67:89\nserial: 2026123001\nserial0: socket\nserial=04ABCDEF0123456789ABCDEF0123456789AB\nSerial Number: Not Specified\nscsi-0QEMU_QEMU_HARDDISK_drive-scsi0"],
);
# ---- disk serial numbers ----
exact @$_ for (
    ['disk serial numbers, one number each', "Serial Number:    S6PXFAKE123456\nata-Example_SSD_870_1TB_S6PXFAKE123456-part1\nID_SERIAL_SHORT=S6PXFAKE123456\n\"serial_number\": \"WD-WCC7K1234567\"\nsn        : S675FAKE123456", "Serial Number:    <serial-1>\nata-Example_SSD_870_1TB_<serial-1>-part1\nID_SERIAL_SHORT=<serial-1>\n\"serial_number\": \"<serial-2>\"\nsn        : <serial-3>"],
    ['by-id names that end in _1', join("\n", map { "nvme-EXAMPLE_NVME_A-00B00_S675FAKE123456$_" } '', '_1', '_1-part1', '-part1'), join("\n", map { "nvme-EXAMPLE_<serial-1>$_" } '', '_1', '_1-part1', '-part1')],
    # nothing in the name shows where the serial number starts, so only a sure answer keeps the whole model
    ['underscores in a serial number', "ata-MODEL_ABC_DEF123456-part1\nnvme-MODEL_ABC_DEF123456_1-part1\nusb-MODEL_X_ABC_DEF123456-0:0\nnvme-MODEL_ABCDE_12", "ata-MODEL_<serial-1>-part1\nnvme-MODEL_<serial-1>_1-part1\nusb-MODEL_<serial-2>-0:0\nnvme-MODEL_<serial-3>"],
    ['the model stays if the serial number is also on its own', "Serial Number: ABC_DEF123456\nata-BIG_MODEL_2TB_ABC_DEF123456-part1\nnvme-BIG_MODEL_ABC_DEF123456_1", "Serial Number: <serial-1>\nata-BIG_MODEL_2TB_<serial-1>-part1\nnvme-BIG_MODEL_<serial-1>_1"],
    ['long USB serial numbers', 'usb-Example_Drive_' . '3132333435' x 6 . '-0:0-part1', 'usb-Example_<serial-1>-0:0-part1'],
    ['spaces in a serial number', "Serial Number:    ABC DEF123456\n\"serial\": \"ABC DEF123456\"\nSERIAL=\"ABC DEF123456\"\nID_SERIAL_SHORT=ABC_DEF123456\n  serial: ABC DEF123456", "Serial Number:    <serial-1>\n\"serial\": \"<serial-1>\"\nSERIAL=\"<serial-1>\"\nID_SERIAL_SHORT=<serial-1>\n  serial: <serial-1>"],
    ['underscores in nvme list and lsblk', "/dev/nvme0n1  /dev/ng0n1  ABC_DEF123456  EXAMPLE\n\nNAME SERIAL        SIZE\nsda  ABC_DEF123456 1T", "/dev/nvme0n1  /dev/ng0n1  <serial-1>  EXAMPLE\n\nNAME SERIAL        SIZE\nsda  <serial-1>    1T"],
    ['kept: files and settings that look like disk names', "nvme-Cli_2.8-1_amd64.deb ata-piix_x usb-storage_quirks nvme-core.multipath=1", "nvme-Cli_2.8-1_amd64.deb ata-piix_x usb-storage_quirks nvme-core.multipath=1"],
    ['udev names that end in _1 or -0:0', "ID_SERIAL=EXAMPLE_NVME_A_S675FAKE123456_1\nID_SERIAL=Example_Drive_323133343536343031393034-0:0", "ID_SERIAL=<serial-1>_1\nID_SERIAL=<serial-2>-0:0"],
    ['udev, with the short serial number too', "ID_SERIAL=EXAMPLE_NVME_A_S675_FAKE123_1\nID_SERIAL_SHORT=S675_FAKE123", "ID_SERIAL=EXAMPLE_NVME_A_<serial-1>_1\nID_SERIAL_SHORT=<serial-1>"],
    ['smartd logs', "Example SSD, S/N:S6PXFAKE123456, WWN:5-002538-f1234567a, FW:1\nWWN Device ID: 5002538f1234567a\nSerial No.: S6PXFAKE123456", "Example SSD, S/N:<serial-1>, WWN:<wwn-1>, FW:1\nWWN Device ID: <wwn-1>\nSerial No.: <serial-1>"],
    ['NVMe IDs with the serial number in hex', 'nvme-nvme.144d-533637354641-4558414d504c45-00000001-part1 nvme.144d-533637354641-4558414d504c45-00000001', 'nvme-nvme.<wwn-1>-part1 nvme.<wwn-1>'],
    ['kept: disk names with no serial number', 'scsi-0QEMU_QEMU_HARDDISK_drive-scsi0-part1 md-name-host:0 S/N ratio 12345 nvme.service', 'scsi-0QEMU_QEMU_HARDDISK_drive-scsi0-part1 md-name-host:0 S/N ratio 12345 nvme.service'],
    ['more disk serial numbers', "Serial Number: 123456789\nATTRS{serial}==\"S6PXFAKE123456\"\n/dev/nvme0n1  /dev/ng0n1  S675FAKE123456  EXAMPLE", "Serial Number: <serial-1>\nATTRS{serial}==\"<serial-2>\"\n/dev/nvme0n1  /dev/ng0n1  <serial-3>  EXAMPLE"],
    ['kept: short plain numbers', 'serial=12345678', 'serial=12345678'],
    ['serial numbers in a table', "NAME    MODEL           SERIAL         WWN\nnvme0n1 EXAMPLE NVME A  S675FAKE123456 eui.0025385a1234567a\nsda     Example SSD 870 S6PXFAKE123456 0x5002538f1234567a\n\nsdb     not a table     text1234567890", "NAME    MODEL           SERIAL         WWN\nnvme0n1 EXAMPLE NVME A  <serial-1>     <wwn-1>\nsda     Example SSD 870 <serial-2>     <wwn-2>\n\nsdb     not a table     text1234567890"],
    ['WWNs', "LU WWN Device Id: 5 002538 f1234567a\nwwn-0x5002538f1234567a-part1\nnvme-eui.0025385a1234567a", "LU WWN Device Id: <wwn-1>\nwwn-0x<wwn-1>-part1\nnvme-eui.<wwn-2>"],
    # not secrets
    ['kept: invocation ID: <id>', "invocation ID: $h32", "invocation ID: $h32"],
    ['kept: InvocationID=<id>', "InvocationID=$h32\nINVOCATION_ID=$h32", "InvocationID=$h32\nINVOCATION_ID=$h32"],
    ['kept: the Invocation line in systemctl status', "     Active: active (running)\n Invocation: $h32\n   Main PID: 1234", "     Active: active (running)\n Invocation: $h32\n   Main PID: 1234"],
    ['Invocation: <key>, not from systemctl status', "Invocation: $h32", 'Invocation: <hex-key>'],
    ['other invocation labels', "lambda invocation: $h32\n\"invocation\":\"$h32\"\n--invocation=$h32\n  Invocation: $h32\n Invocation: $h32 x\n Invocation: " . uc $h32,
        "lambda invocation: <hex-key>\n\"invocation\":\"<hex-key>\"\n--invocation=<hex-key>\n  Invocation: <hex-key>\n Invocation: <hex-key> x\n Invocation: <hex-key>"],
    ['but not other IDs', "Machine ID: $h32\ninvocation token $h32", "Machine ID: <hex-key>\ninvocation token <hex-key>"],
);
run("<prv>$key1</prv>\n00:50:56:12:34:56 00:50:56:12:34:57");
like($err, qr/Hidden: 2 mac, 1 private-key\./, 'the summary counts each one once');
# ---- every command whose password is hidden, joined to a labelled secret ----
for my $c ("redis-cli -a $mix ping", "ldapsearch -x -w $mix -b dc=b", "ldapmodify -w $mix -x", "nxc smb h -p $mix", "netexec smb h -p $mix", "evil-winrm -i h -p $mix",
           "hydra -l bob -p $mix ssh", "smbclient //h/s -U bob%$mix", "rpcclient -U bob%$mix h", "net rpc -U bob%$mix x", "xfreerdp /u:bob /p:$mix /f", "wfreerdp.exe /p:$mix /f",
           "mysql -u root -p$mix db", "mysqldump -p$mix db", "sshpass -p $mix ssh h", "docker login -u bob -p $mix", "podman login -p $mix", "/usr/bin/redis-cli -a $mix ping",
           "snmp-server community $mix", 'cscli console enroll clz9fake0000abcd1234efgh5') {
    (my $want = $c) =~ s/$mix|clz9\w+/<#>/;
    my (@in, @want, @bad);
    for my $l ('X-Auth-Key: ', 'password=', 'DB_PW=') { for my $s ('|', ';', '&&', '||', ' | ', '; ') { push @in, "$l$mix$s$c"; push @want, [$l, $s] } }
    (my $got = run(join "\n", @in)) =~ s/<(?:secret|password|token)>/<#>/g;
    for my $line (split /\n/, $got) {
        my ($l, $s) = @{ shift @want || ['', ''] };
        push @bad, $line unless $line eq "$l<#>$s$want" || $line eq "$l<#> $want";        # "x; y" hides the ; as well
    }
    push @bad, 'too few lines' if @want;
    is_deeply(\@bad, [], 'joined to a label: ' . (split ' ', $c)[0]);
}
# ---- every command after every other one: no rule may take away what another one needs ----
{
    my %c = ('redis-cli' => 'redis-cli -a %s ping', ldapsearch => 'ldapsearch -x -w %s -b dc=b', nxc => 'nxc smb h -u b -p %s', 'evil-winrm' => 'evil-winrm -i h -p %s', hydra => 'hydra -l b -p %s ssh',
        smbclient => 'smbclient //h/s -U bob%%%s', net => 'net rpc -U bob%%%s x', xfreerdp => 'xfreerdp /u:b /p:%s /f', mysql => 'mysql -u root -p%s db', sshpass => 'sshpass -p %s ssh h',
        docker => 'docker login -u b -p %s', snmp => 'snmp-server community %s', cscli => 'cscli console enroll %s', qm => 'qm set 1 --cipassword %s', label => 'password=%s', 'new label' => 'X-Auth-Key: %s',
        curl => 'curl -u bob:%s http://h/', SQL => "ALTER ROLE a WITH PASSWORD '%s'", sudo => 'sudo redis-cli -a %s ping', path => '/usr/bin/ldapmodify -w %s -x');
    for my $a (sort keys %c) {
        my @in = map { my $b = $_; map { sprintf($c{$a}, 'Aa1first9zz') . $_ . sprintf($c{$b}, 'Bb2secnd8yy') } '|', ' | ', ';', '; ', '&', ' && ', '(', ' (', '`', ' `', '$(', ' <(', ' { ', '||' } sort keys %c;
        my @out = split /\n/, run(join "\n", @in);
        is_deeply([scalar @out, grep { /first9|secnd8/ } @out], [scalar @in], "followed by any other command: $a");
    }
}
# ---- labels after every separator ----
for my $s ('|', ';', ',', '&', '(', '`', '&&', '||', ' &') {
    my $got = run(join "\n", map { my $l = $_; map { "$_$s$l" } 'password=x1', 'DB_PW=x1', 'sshpass -p x1', 'redis-cli -a x1', 'nxc smb h -p x1' } 'X-Auth-Key: y1', 'token: y1', 'secret = "y1 z1"', 'otp_seed: y1', 'recovery_codes: y1y1-1234');
    unlike($got, qr/[xyz]1/, "a label after $s");
}
exact @$_ for (
    ['a label after &', 'password=x&X-Auth-Key: y', 'password=<secret>&X-Auth-Key: <secret>'],
    ['a label, then a list of recovery codes', "X-Auth-Key: $mix;Recovery codes:\n  1a2b3-c4d5e\n  2b3c4-d5e6f\npassword=$mix&Backup codes\n  1a2b3-c4d5e", "X-Auth-Key: <secret>;Recovery codes:\n  <recovery-codes>\npassword=<secret>&Backup codes\n  <recovery-codes>"],
    ['a password with every separator in it', "password=a|b;c,d&e(f`g", 'password=<secret>'],
    ['kept: URL parameters around a hidden one', "https://h.example/p?user=a&token=$mix&password=$mix&x=1", 'https://h.example/p?user=a&token=<secret>&password=<secret>&x=1'],
    ['a command after CrowdSec enrollment', "cscli console enroll clz9fake0000abcd1234efgh5 (redis-cli -a short ping)", 'cscli console enroll <token> (redis-cli -a <secret> ping)'],
    ['CrowdSec options with separators in quotes', "cscli console enroll --name \"my vps (home); 1\" clz9fake0000abcd1234efgh5 --overwrite\ncscli console enroll --name docker clz9fake0000abcd1234efgh5", "cscli console enroll --name \"my vps (home); 1\" <token> --overwrite\ncscli console enroll --name docker <token>"],
    ['several netexec passwords, then a command', "nxc smb h -p Pass1 'two words' &abc --shares; redis-cli -a $mix", 'nxc smb h -p <secret> --shares; redis-cli -a <secret>'],
    ['two logins on one line', "docker login -u a -p $mix && docker login -u b -p $mix", 'docker login -u a -p <secret> && docker login -u b -p <secret>'],
);
# ---- private keys in base64: any line length, any order, nothing left over ----
{
    my ($kp, $cp, $ep) = map { $pem->($_) } 'RSA PRIVATE KEY', 'CERTIFICATE', 'EC PRIVATE KEY';
    my $K = '<private-key>'; my %case;
    for my $w (0, 48, 50, 60, 64, 76, 100) {
        my $enc = sub { my $b = encode_base64(shift, ''); $w ? join("\n", $b =~ /.{1,$w}/g) : $b };
        my ($k, $c, $e) = map { $enc->($_) } $kp, $cp, $ep;
        my @l = split /\n/, $k; my $n = 0;
        my $short = join "\n", map { $n++ % 3 ? $_ : (substr($_, 0, 20), length > 20 ? substr($_, 20) : ()) } @l;
        my $end = "\nproxmox\nOK\nDone at 12:00";                                  # unrelated, and the first two could be base64
        my @t = (['certificate, then key', "$c\n$k$end", "$c\n$K$end"], ['key, then certificate', "$k\n$c$end", "$K\n$c$end"], ['certificate, key, certificate', "$c\n$k\n$c$end", "$c\n$K\n$c$end"],
            ['two keys', "$k\n$e$end", "$K\n$K$end"], ['certificate and key encoded together', $enc->("$cp$kp") . $end, "$K$end"], ['key and certificate encoded together', $enc->("$kp$cp") . $end, "$K$end"],
            ['empty lines at the end of the file', $enc->("$kp\n\n\n\n\n\n\n") . $end, "$K$end"], ['other text in the same file', $enc->("${kp}user=bob\nport=22\n" . "note\n" x 30) . $end, "$K$end"],
            ['a two-letter word right after it', "$k\nOK\n$c\nOK", "$K\nOK\n$c\nOK"],
            ['shorter lines in the middle', "$short$end", "$K$end"], ['certificates only', "$c\n$c$end", "$c\n$c$end"], ['an empty line between', "$c\n\n$k$end", "$c\n\n$K$end"],
            ['key cut off before its end', join("\n", $w ? @l[0 .. $#l - 2] : substr($k, 0, -40)) . "\nDone at 12:00", "$K\nDone at 12:00"],
            ['quoted in an email', join("\n", map { "> $_" } @l) . "\nDone at 12:00", "> $K\nDone at 12:00"],
            ['in JSON', '{"k":"' . join('\\r\\n', split /\n/, "$c\n$k") . '","n":"keep"}', '{"k":"' . join('\\r\\n', split(/\n/, $c), $K) . '","n":"keep"}'],
            ['joined with + in code', 'k = "' . join("\" +\n    \"", @l) . "\";\nnext = 1", "k = \"$K\";\nnext = 1"]);
        push @{ $case{$_->[0]} }, [$w, $_->[1], $_->[2]] for @t;
    }
    for my $name (sort keys %case) { is_deeply([map { run($_->[1]) eq "$_->[2]\n" ? () : "line length $_->[0]" } @{ $case{$name} }], [], "base64 key: $name") }
    my $each = join '', map { encode_base64("$_\n") } split /\n/, $kp;
    is(run("${each}proxmox"), "$K\nproxmox\n", 'base64 key: each line encoded on its own');
}
# ---- recovery code lists of any length ----
for my $n (1, 50, 51, 100, 5000) {
    is(run("recovery_codes:\n" . join('', map { sprintf "- abcd-%04d\n", $_ } 1 .. $n) . 'next: value'), "recovery_codes:\n<recovery-codes>\nnext: value\n", "$n recovery codes");
}
is(run("Recovery codes\n" . join '', map { "$_. " . sprintf "abcd-%04d\n", $_ } 1 .. 120), "Recovery codes\n<recovery-codes>\n", '120 numbered recovery codes');
is(run("\$krb5tgs\$23\$*svc\$CORP\$x*\$$h32\$" . 'a1' x 60_000), "\$krb5tgs\$<password-hash>\n", 'a very long Kerberos ticket');
is(run('{"recovery_codes":[' . join(',', map { sprintf '"abcd-%04d"', $_ } 1 .. 2000) . '],"next":1}'), qq({"recovery_codes":<recovery-codes>,"next":1}\n), '2000 recovery codes in one line of JSON');
exact @$_ for (
    ['recovery codes with letters only', "recovery_codes: ABCD-EFGH-IJKL\nbackup codes:\n- abcd-efgh-ijkl\n- mnop-qrst-uvwx", "recovery_codes: <recovery-codes>\nbackup codes:\n<recovery-codes>"],
    ['a code with no digit in the list', "recovery codes:\n  kjhgfdsa\n  a1b2c3d4\n  qwertyui\nKeep them safe", "recovery codes:\n  <recovery-codes>\nKeep them safe"],
    ['codes with a note or checkbox', "recovery codes:\n- [x] abcd-1234 (used)\n- [ ] efgh-5678\n\n- ijkl-9012\n\nThe end 1234", "recovery codes:\n<recovery-codes>\n\nThe end 1234"],
    ['kept: text after a label with no codes', "Recovery codes: see the top drawer\nbackup codes: two-step only\nRecovery codes\nare on paper\nBackup keys:\nnone stored here", "Recovery codes: see the top drawer\nbackup codes: two-step only\nRecovery codes\nare on paper\nBackup keys:\nnone stored here"],
    ['MAC address with single digits, next to a label', "? (10.0.0.7) at 1:2:3:4:5:6 on en0\nether 1:2:3:4:5:6\nmac=01:02:03:04:05:06", "? (10.0.0.7) at <mac-1> on en0\nether <mac-1>\nmac=<mac-1>"],
    ['kept: single digits that are not a MAC address', "1:2:3:4:5:6 at 1:2:3:4:5 at 12:30:45 ratio 1:2:3:4:5:6 at 1:2:3:4:5:6:7 id 0:0:0:0:0:0 at 0:0:0:0:0:0", "1:2:3:4:5:6 at 1:2:3:4:5 at 12:30:45 ratio 1:2:3:4:5:6 at 1:2:3:4:5:6:7 id 0:0:0:0:0:0 at 0:0:0:0:0:0"],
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
is(run('3.' . '0.' x 15 . '2.0.0.0.1.0.0.0.9.f.4.0.1.0.a.2.ip6.arpa 2.0.0.0.1.0.0.0.9.f.4.0.1.0.a.2.ip6.arpa'), "<public-ipv6>.ip6.arpa <public-ipv6>.ip6.arpa\n", 'reverse DNS names');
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
put($rules, "keep *.example.com\n"); chmod 0600, $rules;
is(run("a\@www.example.com b\@x.y.example.com c\@example.com d\@notexample.com e\@example.com.evil.org"),
   "a\@www.example.com b\@x.y.example.com <email> <email> <email>\n", 'keep *.domain covers subdomains only');
for my $bad ('keep *.com', 'keep *.co.uk', 'keep *', 'keep a.*.com', 'no arrow here', 'secretvalue =>', 'ab => short', 'secretvalue => a:b', 'secretvalue => 1.2.3.4', 'keep not_a_domain', "bad\x{1} => x\x{1}y") {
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
for my $big ('a' x 300_000, 'password' x 30_000, 'a-' x 100_000, '1.' x 100_000, ':a' x 100_000, "secret=\"\n" x 3000, "eyJ" x 60_000, "http://" x 40_000, "docker login " x 20_000,
    '00:' x 100_000 . 'zz', '00-' x 100_000 . 'zz', '0000.' x 60_000, 'M' x 300_000, 'LS0tLS1CRUdJTi' x 20_000, 'serial=' x 40_000, 'WWN ' x 75_000, "NAME  SERIAL\n" x 20_000, "recovery codes\n" x 20_000,
    'nxc -p ' x 40_000, 'http://a/announce/' x 15_000, 'a.' x 150_000 . 'ip6.arpa', 'cscli console enroll ' x 14_000, 'PVE:' x 75_000, 'nvme-' . 'a_' x 100_000, 'ID_SERIAL=' . 'a_1' x 60_000, 'nvme.144d-' x 25_000,
    "LS0tLS1CRUdJTi\n" x 20_000, "LS0tLS1CRUdJTi\\n" x 18_000, "$b64key" x 200, "$b64crt" x 200, 'LS0tLS1CRUdJTi' . '\\' x 200_000, "LS0tLS1CRUdJTi" . "\nQUJD" x 50_000,
    'cscli console enroll "' x 13_000, "cscli console enroll " . "('a" x 60_000, 'nxc -p a ' . 'b; ' x 90_000, 'a&token: ' x 30_000, (map { $_ x 300_000, "password=x" . $_ x 300_000 } '&', '|', '(', ','), 'nxc -p a ' . '&' x 300_000, 'cscli console enroll ' . '(' x 300_000, 'cscli console enroll ' . '\"' x 150_000, 'LS0tLS1CRUdJTi' . 'a=' x 100_000, '&(' x 150_000 . 'token', 'a|' x 150_000, 'a;password: ' x 25_000, 'password=a|redis-cli -a ' x 12_000, "recovery codes:\n" . "abcd efgh\n" x 30_000, "recovery codes:\n" . "- abcd-1234\n" x 25_000,
    'recovery codes: [' x 18_000, 'ata-A_' . 'b1_' x 100_000, 'usb-A_1 ' x 37_000, 'at 1:' x 60_000, '$DCC2$' . 'a:key' x 12_000, '$krb5tgs$' . 'ab:' x 60_000, "serial number: a b c d\n" x 13_000, join('', map { 'A' x 60 . "\n" } 1 .. 5000)) {
    my $t = time; my $o = run($big); cmp_ok(time - $t, '<', 10, 'fast on ' . length($big) . ' characters of "' . join('', map { $_ eq "\n" ? '\n' : $_ } split //, substr $big, 0, 12) . '..."');
}
done_testing();

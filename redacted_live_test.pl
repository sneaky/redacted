#!/usr/bin/env perl
# Checks redacted.pl against the real Ghostty and the real osascript, which the tests in
# redacted_test.pl replace with stand-ins. Run it in a NEW Ghostty window, because it fills
# the scrollback and pushes out what was there. Don't type or click until it finishes, in
# about two minutes:
#   perl redacted_live_test.pl ./redacted.pl
#
# It uses your clipboard and opens one extra Ghostty window, then closes it. It makes no
# network connections and needs no sudo. It deletes only its own temp folder and raw files
# that contain its own random ID. The report holds only the results and any error message:
# nothing from your screen or clipboard.
use strict;
use warnings;
use File::Temp qw(tempdir);
use POSIX ();
use Time::HiRes qw(sleep time);

my $script = shift;
die "Usage: perl redacted_live_test.pl path/to/redacted.pl\n" unless $script && -f $script;
die "Run this in a Ghostty window, not in tmux or SSH.\n" unless ($ENV{TERM_PROGRAM} || '') eq 'ghostty' && -t STDIN && !$ENV{TMUX};
$script = "./$script" unless $script =~ m{/};
my $BIN = '/usr/bin';
my $dir = tempdir('redacted-live-XXXXXX', TMPDIR => 1, CLEANUP => 1);
my @report;
sub note { my $line = shift; push @report, $line; print "  $line\n" }
sub ok   { my ($pass, $name) = @_; note(($pass ? 'PASS  ' : 'FAIL  ') . $name) }

sub clip     { my $s = `$BIN/pbpaste`; return defined $s ? $s : '' }
sub set_clip { open my $p, '|-', "$BIN/pbcopy" or die $!; print {$p} shift; close $p }
sub osa      { my $s = `$BIN/osascript -e 'tell application "Ghostty" to $_[0]' 2>/dev/null`; return defined $s ? $s : '' }
(my $tmp = $ENV{TMPDIR} || '/tmp') =~ s{/+$}{};
my %before = map { $_ => 1 } glob "$tmp/*/screen.txt";
sub leftovers { return grep { !$before{$_} } glob "$tmp/*/screen.txt" }
my $id = sprintf 'live-test-%06d', rand 1e6;     # printed in this window, so a file that has it is ours to delete
sub tidy      { for (grep { contents($_) =~ /\Q$id\E/ } leftovers()) { unlink $_; s{/screen\.txt\z}{}; rmdir $_ } }
sub contents  { open my $f, '<', shift or return ''; local $/; my $s = <$f>; return defined $s ? $s : '' }

# Start a command in its own process group. Ctrl+C signals a whole group, so this lets us
# do the same to the command without stopping ourselves.
sub start {
    my @cmd = @_;
    unlink "$dir/err", "$dir/out";               # or a command stopped early shows the last one's
    my $pid = fork;
    die "can't fork: $!\n" unless defined $pid;
    if (!$pid) {
        setpgrp 0, 0;
        if ($cmd[0] =~ m{/script\z}) { open STDIN, '<', '/dev/null' or die }
        open STDERR, '>', "$dir/err" or die;
        open STDOUT, '>', "$dir/out" or die;
        exec @cmd;
        die;
    }
    eval { setpgrp $pid, $pid };
    return $pid;
}
sub finish {                                     # exit code and error text
    waitpid shift, 0;
    return ($? >> 8, contents("$dir/err"));
}
sub verdict {
    my $e = shift;
    return $e =~ /cleaned up\. The/ ? 'cleaned up'     : $e =~ /NOT confirmed/ ? 'not confirmed'
         : $e =~ /NOT cleaned/      ? 'not cleaned up' : $e =~ /Copied|Saved/  ? 'finished' : 'other';
}

chomp(my $mac = `$BIN/sw_vers -productVersion 2>/dev/null` || '?');
note(sprintf 'Ghostty %s, macOS %s, Perl %vd', $ENV{TERM_PROGRAM_VERSION} || '?', $mac, $^V);

print "\n1. Does osascript keep running after Ctrl+C when told to ignore it?\n";
{
    local $SIG{INT} = 'IGNORE';                  # inherited, exactly as redacted.pl does it
    my $pid = start("$BIN/osascript", '-e', 'delay 2', '-e', 'return "survived"');
    sleep 0.7; kill 'INT', -$pid;
    finish($pid);
    open my $f, '<', "$dir/out"; my $got = <$f>;
    ok(($got || '') =~ /survived/, 'osascript survives Ctrl+C');
}

print "\n2. Full capture, with more lines than fit on screen, and full rows\n";
my ($wide) = `/bin/stty size` =~ /\d+ (\d+)/;
$wide = 80 unless $wide;
print "$id\n", map { "$_\n" } 1 .. 300;
my ($code, $err, $text, $took);
for ([1, "\r", 'a row with one column free'], [0, "\r", 'a full row'], [0, '', 'a full row with the cursor at its end']) {
    my ($free, $end, $name) = @$_;
    my $row = "$id " . '.' x ($wide - $free - length("$id |")) . '|';
    print $row, $end;                            # no newline, so this is the row we capture on
    my $began = time;
    ($code, $err) = finish(start('perl', $script));
    $took = time - $began;                       # so the interrupts below can cover all of it
    $text = clip();
    ok($code == 0 && $text =~ /^\Q$row\E\n?\z/m, "$name is kept whole");
    if ($code) { $err =~ s/\s*\n\s*/ | /g; note("      it said: $err") }
    print "\n";
}
ok($text =~ /^\Q$id\E\n1\n2\n/m && $text =~ /^299\n300$/m, 'all 300 lines captured');
ok(!leftovers(), 'no raw file left');

print "\n3. While another window is in front, and is being captured too\n";
open my $o, '>', "$dir/other" or die; print {$o} "#!/bin/sh\necho $id-other-window\nexec sleep 300\n"; close $o; chmod 0755, "$dir/other";
my $win = osa(qq{get id of (new window with configuration {command:"$dir/other"})}); chomp $win;
if ($win) {
    my $its = qq{(first window whose id is "$win")};
    sleep 1.5;
    ($code, $err) = finish(start('perl', $script));
    ok($code == 0 && clip() =~ /^\Q$id\E$/m && clip() !~ /other-window/, 'captured this window, not the front one');
    ok(!leftovers(), 'no raw file left');
    my $loop = start("$BIN/osascript", '-e', 'tell application "Ghostty"', '-e', "set t to focused terminal of selected tab of $its",
        '-e', 'repeat 3000 times', '-e', 'perform action "write_screen_file:copy" on t', '-e', 'delay 0.01', '-e', 'end repeat', '-e', 'end tell');
    sleep 0.5;
    my (%round, $wrong);
    for my $i (1 .. 20) {
        ($code, $err) = finish(start('perl', $script, '-o', "$dir/round$i"));
        $round{verdict($err)}++;
        my $got = contents("$dir/round$i");
        $wrong++ if length $got ? $got !~ /^\Q$id\E$/m || $got =~ /other-window/ : verdict($err) ne 'not confirmed';
    }
    kill 'TERM', $loop; waitpid $loop, 0; sleep 0.5;
    note('      messages: ' . join ', ', map { "$_ $round{$_}" } sort keys %round);
    my @left = leftovers();
    my @its  = grep { contents($_) =~ /other-window/ } @left;
    note(sprintf '      raw files: %d from the other window, %d from this one', scalar @its, @left - @its);
    ok(@its && !$wrong, "never took the other window's text");
    tidy();
    osa("close window $its");
} else { note('SKIP  could not open a second window') }

print "\n4. Something else is copied at an exact moment\n";
# This runs the script's own AppleScript, with one line added at a chosen place.
{
    my ($as) = contents($script) =~ /<<"END_OF_SCRIPT";\n(.*?)^END_OF_SCRIPT$/ms;
    my $tty  = POSIX::ttyname(0);
    ($as = defined $as ? $as : '') =~ s/\$tty/$tty/;
    my $ask = sub {
        my ($at, $line) = @_;
        my @as = map { index($_, $at) == 0 ? ($line, $_) : $_ } split /\n/, $as;
        open my $p, '-|', "$BIN/osascript", map { ('-e', $_) } 'use scripting additions', @as or return '';
        my $got = do { local $/; <$p> }; close $p;
        $got = '' unless defined $got; $got =~ s/\s+\z//;
        return $got;
    };
    my %rise;
    $rise{$ask->('if countAfter', 'return "rise " & (countAfter - countBefore)')}++ for 1 .. 30;
    note('      the count: ' . join ', ', map { "$_ ($rise{$_} times)" } sort keys %rise);
    ok(($rise{'rise 1'} || 0) == 30, 'a capture raises the clipboard count by exactly one, every time');
    for (['set countBefore', 'before the first count', 1], ['tell application "Ghostty" to set didSave', 'just before Ghostty is asked', 0],
         ['set thePath', 'just after Ghostty answers', 0], ['set countAfter', 'just after the path is read', 0], ['if countAfter', 'after the last count', 1]) {
        my ($at, $when, $ours) = @$_;
        my @got = map { $ask->($at, qq{do shell script "printf other | $BIN/pbcopy"}) } 1 .. 3;
        ok(3 == grep({ $ours ? contents($_) =~ /^\Q$id\E$/m : $_ eq 'unsure' } @got), "copied $when: " . ($ours ? 'the file is still ours' : 'refused'));
    }
    tidy();
}

print "\n5. Interrupted at 40 moments, from start to finish of a capture\n";
my (%said, %held);
for my $i (0 .. 39) {
    set_clip('live-test clipboard');
    my $pid = start('perl', $script);
    sleep $took * 1.1 * $i / 39; kill 'INT', -$pid;
    ($code, $err) = finish($pid); sleep 0.3;
    my $now = clip();
    $said{$err =~ /\S/ ? verdict($err) : 'no message'}++;
    $held{ $now eq 'live-test clipboard' ? 'unchanged'
         : $now =~ m{\A/\S+/screen\.txt\s*\z} ? "Ghostty's path"
         : $now =~ /^\Q$id\E\n1\n2\n/m && $now =~ /^299\n300$/m ? 'complete result'
         : $now eq '' ? 'empty' : 'something else' }++;
}
note('      messages: '  . join ', ', map { "$_ $said{$_}" } sort keys %said);
note('      clipboard: ' . join ', ', map { "$_ $held{$_}" } sort keys %held);
ok(!leftovers(), 'no raw file left after 40 interrupts');
ok(!$said{'not confirmed'} && !$said{'not cleaned up'}, 'every cleanup confirmed');
ok(!$held{empty} && !$held{'something else'}, 'clipboard only ever holds the old text, a path or a complete result');

print "\n6. AppleScript fails (run in a terminal that Ghostty does not know)\n";
set_clip('live-test clipboard');
my $t0 = time;
($code, $err) = finish(start("$BIN/script", '-q', "$dir/nested", 'perl', $script));
open my $n, '<', "$dir/nested"; my $said = do { local $/; <$n> };
ok(($said || '') =~ /Ghostty refused/, 'refused');
ok(clip() eq 'live-test clipboard', 'clipboard untouched');
ok(!leftovers(), 'no raw file left');
note(sprintf '      took %.1f seconds', time - $t0);

print "\n7. Reserved character inside a label\n";
open my $p, '|-', "perl '$script' 2>/dev/null" or die; print {$p} "pass\xEF\xB7\x92word=hunter2\n"; close $p;
ok(clip() !~ /hunter2/, 'hidden');

print "\n8. Scrollback completely full\n";
# Ghostty drops the oldest lines a whole page at a time. This finds the exact line where that
# happens, stops one line short of it, and captures twice. Printing even one newline there
# would lose a page. Nothing else may print until the end. The first bursts are bigger than
# Ghostty's 256 KB queue, to check that a capture waits for everything printed before it.
{
    my ($n, $late, $bad) = (0, 0, 0);
    my $add   = sub { print join '', map { 'f' . ++$n . "\n" } 1 .. shift };
    my $first = sub {                            # the oldest line, if it is one of these
        my ($c) = finish(start('perl', $script));
        my $s = clip();
        $bad++ if $c; $late++ if $s !~ /^f$n\n?\z/m;
        return $s =~ /\Af(\d+)\n/ ? $1 : 0;
    };
    my ($old, $page) = (0, 0);
    while (!$old && !$bad && $n < 400_000) { $add->(60_000); $old = $first->() }
    if ($old) {
        for my $step (50, 7, 1) {
            my ($new, $tries) = ($old, 0);
            while ($new == $old && $tries++ < 100) { $add->($step); $new = $first->() }
            ($page, $old) = ($new - $old, $new);
            $add->($page - $step) if $page > $step;
        }
        my @at = ($first->(), $first->());
        $add->(1); my $over = $first->();
        note("      full after about $n lines, $page lines to a page");
        ok($page > 0 && $over == $old + $page, 'one more line does drop the oldest page');
        ok($at[0] == $old && $at[1] == $old, 'one line short of that, two captures lose nothing');
    } else { note("SKIP  not full after $n lines (is scrollback-limit raised?)") }
    ok(!$bad && !$late, 'each capture ends with the last line printed');
    ok(!leftovers(), 'no raw file left');
}

print "\n===== paste from here =====\n", map({ "$_\n" } @report), "===== to here =====\n";
if (my @left = leftovers()) { print "\nThese hold UNREDACTED text from this window. Delete them yourself:\n", map { "  $_\n" } @left }

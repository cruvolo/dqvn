#!/usr/bin/perl
#
# generate a header file with build information
#

if ($#ARGV < 2 || $#ARGV > 3 || $ARGV[0] =~ /-h/ || $ARGV[0] =~ /--help/) {
    print STDERR "$0: writes version.h to stdout\n";
    print STDERR "  usage: $0 <buildtype> <component prefix> <component name> <path/to/stamp.file>\n";
    exit 1;
}

my $buildtype = $ARGV[0];
my $compprefix = $ARGV[1];
my $compname = $ARGV[2];
my $stampfile = $ARGV[3];

if (not -r $stampfile) {
  print STDERR "$0: stamp file unreadable: $stampfile\n";
  exit 1;
}

my ($branch, $tracking, $branchstatus, $version, $commit, $dirty, $os, $timestamp, $user, $host);

open(STAMP, '<', $stampfile);
while(<STAMP>) {
  chomp;
  if (/^BRANCH=(.*)$/) {
    $branch = $1;
  } elsif (/^TRACKING=(.*)$/) {
    $tracking = $1;
  } elsif (/^BRANCHSTATUS=(.*)$/) {
    $branchstatus = $1;
  } elsif (/^VERSION=(.*)$/) {
    $version = $1;
  } elsif (/^COMMIT=(.*)$/) {
    $commit = $1;
  } elsif (/^DIRTY=(.*)$/) {
    $dirty = $1;
  } elsif (/^OS=(.*)$/) {
    $os = $1;
  } elsif (/^TIMESTAMP=([0-9: -]+Z)$/) {
    $timestamp = $1;
  } elsif (/^USER=(.*)$/) {
    $user = $1;
  } elsif (/^HOST=(.*)$/) {
    $host = $1;
  }
}
close(STAMP);

$dirty = "dirty" if $dirty;
$dirty = "clean" if not $dirty;

print STDOUT "// generated file. do not commit. do not edit.\n";
print STDOUT "#define DQVN_${compprefix}_VER_VERSION \"$version\"\n";
print STDOUT "#define DQVN_${compprefix}_VER_BRANCH \"$branch\"\n";
print STDOUT "#define DQVN_${compprefix}_VER_TRACKING \"$tracking\"\n";
print STDOUT "#define DQVN_${compprefix}_VER_BRANCHSTATUS \"$branchstatus\"\n";
print STDOUT "#define DQVN_${compprefix}_VER_COMMIT \"$commit\"\n";
print STDOUT "#define DQVN_${compprefix}_VER_DIRTY \"$dirty\"\n";
print STDOUT "#define DQVN_${compprefix}_VER_OS \"$os\"\n";
print STDOUT "#define DQVN_${compprefix}_VER_TIMESTAMP \"$timestamp\"\n";
print STDOUT "#define DQVN_${compprefix}_VER_USER \"$user\"\n";
print STDOUT "#define DQVN_${compprefix}_VER_HOST \"$host\"\n";
print STDOUT "#define DQVN_${compprefix}_VER_BUILDTYPE \"$buildtype\"\n";
print STDOUT "#define DQVN_${compprefix}_VER_COMPONENT \"$compname\"\n";
print STDOUT "#define DQVN_${compprefix}_BUILD \"$compname $version $branch (from $tracking)($branchstatus) $commit ($dirty) $timestamp by $user\@$host ($os: $buildtype)\"\n";

exit 0;

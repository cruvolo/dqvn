#!/usr/bin/perl
#
# generate build stamp

use strict;
use POSIX qw(strftime);

if ($#ARGV != 1) {
  print "$0: creates build stamp file\n";
  print "  usage: $0 <version> <path/to/stamp.file>\n";
  exit 1;
}

my $version = $ARGV[0];
my $stampfile = $ARGV[1];

if (not defined $ENV{'TOPDIR'} or $ENV{'TOPDIR'} eq "") {
  print "$0: 'TOPDIR' environment variable not set\n";
  exit 1;
}

# read branch and repo status from 'git status -s -b':
my $branch;
my $remote;
my $branchstatus = "";
my $isDirty = 0;
open (GITSTATUS, "git -C \"\$TOPDIR\" status -s -b |");
while (<GITSTATUS>) {
  if (/^## No commits yet/) {
    print "error: no commits\n";
    exit 1;
  }
  if (/^## (\w+)\.\.\.([\w\/]+)\b\s*(.*)$/) {
    ($branch, $remote, $branchstatus) = ($1, $2, $3);
  } elsif (/^## (.*?)$/) {
    $branch = $1;
    $remote = "";
    $branchstatus = "";
  }
  $isDirty = 1 if /^[MAD]/ or /^.[MAD]/;
}
close(GITSTATUS);

# read last commit
my $commit = `git log --oneline | head -1 | awk '{print \$1}'`;
chomp $commit;

# get timestamp
my $timestamp = strftime("%Y-%m-%d %H:%M:%SZ", gmtime(time()));
# TODO: strftime portability?

# get OS from os.sh
my $os = `sh \$TOPDIR/makefiles/os.sh`;
chomp $os;

# username
my $username = getlogin || getpwuid($<) || "unknown";

# hostname
my $hostname = `hostname`;
chomp $hostname;

# write info to file
open(STAMP, '>', $stampfile) or die "Unable to open $stampfile for writing.";
print STAMP "VERSION=$version\n";
print STAMP "BRANCH=$branch\n";
print STAMP "TRACKING=$remote\n";
print STAMP "BRANCHSTATUS=$branchstatus\n";
print STAMP "COMMIT=$commit\n";
print STAMP "DIRTY=$isDirty\n";
print STAMP "OS=$os\n";
print STAMP "TIMESTAMP=$timestamp\n";
print STAMP "USER=$username\n";
print STAMP "HOST=$hostname\n";
close(STAMP);

exit 0;


# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD
# SPDX-License-Identifier: BSD-2-Clause
#
# rules.mk: GNU Makefile build rules
#

# Prerequisites below name per-target variables such as $($@_OBJS) and
# $($*_OBJS).  $@ and $* have no value while the makefile is read, so without
# secondary expansion those prerequisites would expand to nothing; the rules
# would then have no prerequisites at all and never relink.  The doubled '$'
# defers each expansion to the second (target-aware) pass.  Only the _OBJS and
# _DEPS variables belong in prerequisite position: _LIBS holds linker flags
# (-L..., -l...), which name no file and cannot be prerequisites.
.SECONDEXPANSION:

.PHONY: default
default: all
.PHONY: all
all:
	$(MAKE) prep
	$(MAKE) libs
	$(MAKE) exes tests

#preparation
.PHONY: prep
prep:
	$(MAKE) outdirs
	$(MAKE) stamp
	$(MAKE) derived
	$(MAKE) depend

.PHONY: incr
incr: incremental
.PHONY: incremental
incremental:
	$(MAKE) libs
	$(MAKE) exes tests

# recurse to subdirectories
.PHONY: subdirs
subdirs:
	@for dir in $(SUBDIRS); do \
		echo $(MAKE) -C $$dir $(MAKECMDGOALS); \
		$(MAKE) -C $$dir $(MAKECMDGOALS) || exit $$? ; \
	done

#
# manage output directories
#
VPATH=$(OUTDIR)

.PHONY: outdirs
outdirs: subdirs
	@if [ "$(BUILD)" = "" ]; then \
		echo "BUILD not set."; \
		exit 1; \
	fi;
	$(MKDIRALL) $(OUTDIR)

.PHONY: clean
clean: subdirs
	-rm -rf $(OUTDIR)/*

.PHONY: realclean
realclean: clean-derived subdirs
	-rm -rf out

#
# building native C and C++ code
#

%$(O): %.c
	$(CCMD)

%$(O): %.cpp
	$(CXXCMD)

%.ii: %.c
	$(CPPCMD)

%.ii: %.cpp
	$(CXXPPCMD)

%.s: %.c
	$(CASMCMD)

%.s: %.cpp
	$(CXXASMCMD)

# all of the binaries to build
BUILDEXES = $(EXES) $(EXES_$(OS))

# all of the test binaries to build
BUILDTESTS = $(TESTEXES) $(TESTEXES_$(OS))

# all of the libraries to build
BUILDLIBS = $(LIBS) $(LIBS_$(OS))

# includes.  Put the dependency include paths from the component makefiles
# (for example the pkg-config flags for openssl@3) ahead of any CPPFLAGS
# inherited from the environment, such as a generic -I/opt/homebrew/include,
# so those paths cannot shadow the headers of the version pkg-config selects.
INCFLAGS += $(addprefix -I,$(INCPATH) .)
CPPFLAGS := $(INCFLAGS) $(CPPFLAGS)

# executables:
$(BUILDEXES): $$($$@_OBJS) $$($$@_DEPS)
	@if [ "$(strip $($@_CXXFILES))" = "" ]; then \
	echo $(LINKCMD) $(LDFLAGS) -o $(OUTDIR)/$@ \
		$(addprefix $(OUTDIR)/,$($@_OBJS)) $($@_LIBS) ;\
	$(LINKCMD) $(LDFLAGS) -o $(OUTDIR)/$@ \
		$(addprefix $(OUTDIR)/,$($@_OBJS)) $($@_LIBS) ;\
	else \
	echo $(CXXLINKCMD) $(LDFLAGS) -o $(OUTDIR)/$@ \
		$(addprefix $(OUTDIR)/,$($@_OBJS)) $($@_LIBS);\
	$(CXXLINKCMD) $(LDFLAGS) -o $(OUTDIR)/$@ \
		$(addprefix $(OUTDIR)/,$($@_OBJS)) $($@_LIBS);\
	fi

$(BUILDTESTS): $$($$@_OBJS) $$($$@_DEPS)
	@if [ "$(strip $($@_CXXFILES))" = "" ]; then \
	echo $(LINKCMD) $(LDFLAGS) -o $(OUTDIR)/$@ \
		$(addprefix $(OUTDIR)/,$($@_OBJS)) $($@_LIBS) ;\
	$(LINKCMD) $(LDFLAGS) -o $(OUTDIR)/$@ \
		$(addprefix $(OUTDIR)/,$($@_OBJS)) $($@_LIBS) ;\
	else \
	echo $(CXXLINKCMD) $(LDFLAGS) -o $(OUTDIR)/$@ \
		$(addprefix $(OUTDIR)/,$($@_OBJS)) $($@_LIBS);\
	$(CXXLINKCMD) $(LDFLAGS) -o $(OUTDIR)/$@ \
		$(addprefix $(OUTDIR)/,$($@_OBJS)) $($@_LIBS);\
	fi

# dynamic lib: use $D
%$(D): $$($$*_OBJS) $$($$*_DEPS)
	@if [ "$(strip $($*_CXXFILES))" = "" ]; then \
	echo $(LINKCMD) $(SOFLAGS) -o $(OUTDIR)/$@ \
		$(addprefix $(OUTDIR)/, $($*_OBJS)) $($*_LIBS) ; \
	$(LINKCMD) $(SOFLAGS) -o $(OUTDIR)/$@ \
		$(addprefix $(OUTDIR)/, $($*_OBJS)) $($*_LIBS) ; \
	else \
	echo $(CXXLINKCMD) $(SOFLAGS) -o $(OUTDIR)/$@ \
		$(addprefix $(OUTDIR)/, $($*_OBJS)) $($*_LIBS) ; \
	$(CXXLINKCMD) $(SOFLAGS) -o $(OUTDIR)/$@ \
		$(addprefix $(OUTDIR)/, $($*_OBJS)) $($*_LIBS) ; \
	fi

# static lib: use $A
%$(A): $$($$*_OBJS)
	$(AR) $(ARCREATE) $(OUTDIR)/$@ $(addprefix $(OUTDIR)/, $($*_OBJS))

.PHONY: exes
exes: subdirs $(BUILDEXES)

# test binaries are separate from exes; `make test` builds and runs them
.PHONY: tests
tests: subdirs $(BUILDTESTS)

# Run every test binary; a nonzero exit fails the build (so CI fails on a
# failing test).  The framework adds no rpath, so the loader search path is
# populated from each test's <exe>_LDPATH variable (a colon-separated list of
# library directories, e.g. LIB_DQVN_LDPATH from libdqvn.mk), preserving any
# pre-existing value from the environment.  The variable is named per platform
# ($(TEST_ENV)): extra environment for the test binaries, set by the OS makefiles
# of a build that needs it and empty otherwise.  The sanitizer build uses it to
# hand LeakSanitizer the suppressions for the io_context the test support leaks
# on purpose (lib/tests/lsan.supp).
#
# ($(LDPATHVAR)): Linux and other ELF systems search LD_LIBRARY_PATH, while
# macOS searches DYLD_LIBRARY_PATH.  LDPATH is NOT a loader variable on either
# platform, so setting it alone leaves the library unfound.
.PHONY: test
test: tests
	@$(foreach t,$(BUILDTESTS),echo "  test: $(t)"; \
	  lp="$($(t)_LDPATH)"; \
	  if [ -n "$${$(LDPATHVAR)}" ]; then lp="$$lp$(LDPATHSEP)$${$(LDPATHVAR)}"; fi; \
	  env "$(LDPATHVAR)=$$lp" $(TEST_ENV) $(OUTDIR)/$(t) $(TEST) || exit 1; )

.PHONY: libs
libs: subdirs $(BUILDLIBS)

DEPENDFILE=$(OUTDIR)/depend

CXXFILES := $(foreach exe, $(BUILDEXES), $($(exe)_CXXFILES)) \
	$(foreach exe, $(BUILDTESTS), $($(exe)_CXXFILES)) \
	$(foreach lib, $(BUILDLIBS), $($(subst $(strip $A),,$(lib))_CXXFILES)) \
	$(foreach lib, $(BUILDLIBS), $($(subst $(strip $D),,$(lib))_CXXFILES))

CFILES := $(foreach exe, $(BUILDEXES), $($(exe)_CFILES)) \
	$(foreach exe, $(BUILDTESTS), $($(exe)_CFILES)) \
	$(foreach lib, $(BUILDLIBS), $($(subst $(strip $A),,$(lib))_CFILES)) \
	$(foreach lib, $(BUILDLIBS), $($(subst $(strip $D),,$(lib))_CFILES))

OBJFILES := $(subst .cpp,$(strip $O),$(CXXFILES)) \
	$(subst .c,$(strip $O),$(CFILES))

.PHONY: objs
objs: $(OBJFILES)

#
# Misc
#

.PHONY: tags
tags:
	cd $(TOPDIR) ; $(CTAGS) --C++-kinds=+cdefglmnpstuvx --extra=+fq -R -f $@

#
# build stamp, used for version stamps
#
# $(VERSION) comes from makefiles/version.mk
#
STAMPFILE=$(TOPDIR)/$(OUTDIR)/stamp
stamp:
ifeq ($(CURDIR),$(TOPDIR))
	$(MKDIRALL) $(TOPDIR)/$(OUTDIR)
	$(PERL) $(TOPDIR)/tools/stamp.pl "$(VERSION)" $(STAMPFILE)
endif

.PHONY: restamp
restamp:
	$(MKDIRALL) $(TOPDIR)/$(OUTDIR)
	-rm -f $(STAMPFILE)
	$(PERL) $(TOPDIR)/tools/stamp.pl "$(VERSION)" $(STAMPFILE)


#
# derived files
#
.PHONY: derived
derived: $(DERIVEDFILES) subdirs

.PHONY: clean-derived
clean-derived:
ifneq ($(strip $(DERIVEDFILES)),)
	-rm -f $(DERIVEDFILES)
endif

#
# automatic makefile dependencies
#
.PHONY: depend
depend: $(OUTDIR) subdirs $(CFILES) $(CXXFILES)
ifneq ($(strip $(CXXFILES) $(CFILES)),)
	rm -f $(DEPENDFILE)
	touch $(DEPENDFILE)
endif
ifneq ($(strip $(CXXFILES)),)
	$(DEPENDCXX) $(CXXFILES) >> $(DEPENDFILE)
endif
ifneq ($(strip $(CFILES)),)
	$(DEPENDCC) $(CFILES) >> $(DEPENDFILE)
endif

# should come last in this file?
-include $(DEPENDFILE)

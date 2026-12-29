# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# dqvn::lote -- ARRL's Logbook of The World integration classes
# Consumer (libdqvn.so) folds it in via libdqvn_lotw.mk rather than taking a
# dependency on another shared object.

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/lib/crypto.mk

LIBS=libdqvn_lotw$A

INCPATH += ../../include
INCPATH += $(OUTDIR)
INCFLAGS += $(INC_CRYPTO)

$(OUTDIR)/LotwRootCert_2023.h: lotw_root_2023.pem
	python3 $(TOPDIR)/tools/file2header.py lotw_root_2023.pem "dqvn::lotw::root_cert_2023" > $@

$(OUTDIR)/LotwRootCert_2015.h: lotw_root_2015.pem
	python3 $(TOPDIR)/tools/file2header.py lotw_root_2015.pem "dqvn::lotw::root_cert_2015" > $@

DERIVEDFILES = $(OUTDIR)/LotwRootCert_2015.h \
	       $(OUTDIR)/LotwRootCert_2023.h

libdqvn_lotw_CXXFILES = Lotw.cpp LotwProfile.cpp LotwTrust.cpp
libdqvn_lotw_OBJS = $(libdqvn_lotw_CXXFILES:.cpp=$O)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk



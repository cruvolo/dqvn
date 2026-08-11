# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/libdqvn.mk
include $(TOPDIR)/makefiles/lib/cppunit.mk
include $(TOPDIR)/makefiles/lib/boost_log.mk

TESTEXES=dqvn-lib-test$E

INCPATH += ../include
INCPATH += $(INC_CPPUNIT)

# The test sources include Log.h (and thus Boost.Log headers), so the shared-
# library define must precede them; see boost_log.mk.
CPPFLAGS += $(LIB_BOOST_LOG_DEFS)

dqvn-lib-test_CXXFILES = test_dqvn.cpp test_dqvn_crypto.cpp
dqvn-lib-test_OBJS = $(dqvn-lib-test_CXXFILES:.cpp=$O)
dqvn-lib-test_LIBS = $(LIB_DQVN) $(LIB_CPPUNIT) $(LIB_BOOST_LOG)
dqvn-lib-test_LDPATH = $(LIB_DQVN_LDPATH)
dqvn-lib-test: $(dqvn-lib-test_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk

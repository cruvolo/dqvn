# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/lib/boost_asio.mk

EXES=timer-thread-teardown$E

CPPFLAGS += $(LIB_BOOST_ASIO_DEFS)

timer-thread-teardown$E_CXXFILES = timer-thread-teardown.cpp
timer-thread-teardown$E_OBJS = $(timer-thread-teardown$E_CXXFILES:.cpp=$O)
timer-thread-teardown$E_LIBS = $(LIB_BOOST_ASIO)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk

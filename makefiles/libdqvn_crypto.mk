# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: 2-clause BSD

LIB_DQVN_CRYPTO_LDPATH = $(TOPDIR)/lib/src/crypto/$(OUTDIR)

LIB_DQVN_CRYPTO_linux = -L$(LIB_DQVN_CRYPTO_LDPATH) -Wl,--whole-archive -ldqvn_crypto -Wl,--no-whole-archive
LIB_DQVN_CRYPTO_macos = -Wl,-force_load,$(LIB_DQVN_CRYPTO_LDPATH)/libdqvn_crypto$A
LIB_DQVN_CRYPTO = $(LIB_DQVN_CRYPTO_$(OS))

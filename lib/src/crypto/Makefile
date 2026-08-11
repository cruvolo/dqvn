# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# dqvn::crypto — match hashing (Argon2id on libargon2) and SHA-256/HMAC-SHA256
# (on OpenSSL libcrypto).  Built as a static archive; consumers (the lib tests,
# and later node/client) fold it in via libdqvn_crypto.mk rather than taking a
# runtime dependency on another shared object.

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/lib/argon2.mk
include $(TOPDIR)/makefiles/lib/crypto.mk

LIBS=libdqvn_crypto$A

INCPATH += ../../include
INCPATH += $(INC_ARGON2)
INCPATH += $(INC_CRYPTO)

libdqvn_crypto_CXXFILES = Hash.cpp Sha256.cpp AesGcm.cpp KeyPair.cpp Ed25519KeyPair.cpp RsaKeyPair.cpp
libdqvn_crypto_OBJS = $(libdqvn_crypto_CXXFILES:.cpp=$O)
libdqvn_crypto$A: $(libdqvn_crypto_OBJS)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk

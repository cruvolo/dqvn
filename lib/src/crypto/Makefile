# (c)2026 Chris Ruvolo K2CR. All rights reserved.
# License: LGPLv3 only

# dqvn::crypto -- match hashing (Argon2id on libargon2) and SHA-256/HMAC-SHA256
# (on OpenSSL libcrypto).  Built as a static archive; consumer (libdqvn.so),
# folds it in via libdqvn_crypto.mk rather than taking a dependency on another
# shared object.

# initialization makefile
include $(TOPDIR)/makefiles/start.mk
include $(TOPDIR)/makefiles/lib/argon2.mk
include $(TOPDIR)/makefiles/lib/crypto.mk

LIBS=libdqvn_crypto$A

INCPATH += ../../include
# OpenSSL first so its headers win over any other include directory.
INCFLAGS += $(INC_CRYPTO)
INCFLAGS += $(INC_ARGON2)

libdqvn_crypto_CXXFILES = Hash.cpp Sha256.cpp AesGcm.cpp KeyPair.cpp \
                          P384KeyPair.cpp Ed25519KeyPair.cpp RsaKeyPair.cpp \
                          X509Certificate.cpp CertificateChain.cpp
libdqvn_crypto_OBJS = $(libdqvn_crypto_CXXFILES:.cpp=$O)

# include the main makefiles
include $(TOPDIR)/makefiles/rules.mk

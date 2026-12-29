// Empty on purpose. deps/smallclue/src/checksum_app.c includes this for
// OPENSSL_init_crypto, which it calls in the PSCAL apps only (PSCAL_TARGET_IOS).
// AOK has no OpenSSL to start: see evp.h beside this file.

#ifndef AOK_SMALLCLUE_SHIM_OPENSSL_CRYPTO_H
#define AOK_SMALLCLUE_SHIM_OPENSSL_CRYPTO_H
#endif

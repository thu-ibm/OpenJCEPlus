/*
 * Copyright IBM Corp. 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

/*
 * RSA key generation, import/export and raw RSA operations (used by
 * NONEwithRSA signatures).  Key handles are EVP_PKEY* stored as jlong.
 *
 * Key formats (must match the Java layer):
 *   createPrivateKey   : PKCS#1 RSAPrivateKey DER. Keys that carry only n, e, d
 *                        (RSAPrivateKeySpec, no CRT fields) are accepted.
 *   createPublicKey    : PKCS#1 RSAPublicKey DER.
 *   getPrivateKeyBytes : PKCS#1 RSAPrivateKey DER.
 *   getPublicKeyBytes  : PKCS#1 RSAPublicKey DER.
 *
 * The low-level RSA API is intentionally retained: OpenSSL 3's EVP_PKEY
 * operations refuse n/e/d-only private keys, while RSA_private_encrypt and
 * RSA_sign work on them.
 */

#define OPENSSL_SUPPRESS_DEPRECATED

#include <jni.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include "com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation.h"
#include "Utils.h"

#define DEFAULT_PUBLIC_EXPONENT 65537UL

#define MAX_RSA_KEY_BITS 16384

/* Padding IDs, must match com.ibm.crypto.plus.provider.base.RSAPadding. */
#define RSA_PADDING_ID_NONE  0
#define RSA_PADDING_ID_PKCS1 1

//============================================================================
// Bounds-checked DER helpers (used for n/e/d-only private keys)
//============================================================================

/* Reads a DER length at *pp; succeeds only if that many bytes remain. */
static int derReadLen(const unsigned char **pp, const unsigned char *end, size_t *len)
{
    const unsigned char *p = *pp;
    size_t l = 0;
    int nb;
    int i;

    if (p >= end) {
        return 0;
    }
    if ((*p & 0x80) == 0) {
        l = *p++;
    } else {
        nb = *p++ & 0x7f;
        if (nb == 0 || nb > 4 || (size_t)(end - p) < (size_t)nb) {
            return 0;
        }
        for (i = 0; i < nb; i++) {
            l = (l << 8) | *p++;
        }
    }
    if (l > (size_t)(end - p)) {
        return 0;
    }
    *pp  = p;
    *len = l;
    return 1;
}

/* Consumes a tag and its length. */
static int derEnter(const unsigned char **pp, const unsigned char *end,
                    unsigned char tag, size_t *len)
{
    if (*pp >= end || **pp != tag) {
        return 0;
    }
    (*pp)++;
    return derReadLen(pp, end, len);
}

/* Reads a DER INTEGER as an unsigned BIGNUM. Returns NULL on failure. */
static BIGNUM *derReadInteger(const unsigned char **pp, const unsigned char *end)
{
    size_t  len = 0;
    BIGNUM *bn  = NULL;

    if (!derEnter(pp, end, 0x02, &len) || len == 0) {
        return NULL;
    }
    bn = BN_bin2bn(*pp, (int)len, NULL);
    if (bn != NULL) {
        *pp += len;
    }
    return bn;
}

/* Builds an RSA holding only n, e, d. Takes ownership of the BIGNUMs. */
static RSA *rsaFromNED(BIGNUM *n, BIGNUM *e, BIGNUM *d)
{
    RSA *rsa = RSA_new();

    if (rsa == NULL || RSA_set0_key(rsa, n, e, d) != 1) {
        RSA_free(rsa);
        BN_free(n);
        BN_free(e);
        BN_clear_free(d);
        return NULL;
    }
    return rsa;
}

/*
 * Parses a PKCS#1 RSAPrivateKey. Full CRT keys are returned as parsed. Keys
 * without CRT parameters, or that OpenSSL rejects (e == 0), are rebuilt from
 * n, e, d with e defaulting to 65537 (blinding is disabled in that case).
 */
static RSA *parseRsaPrivateKey(const unsigned char *data, long len)
{
    const unsigned char *p   = data;
    const unsigned char *q   = data;
    const unsigned char *end = data + len;
    const BIGNUM        *pf  = NULL;
    const BIGNUM        *qf  = NULL;
    const BIGNUM        *rn  = NULL;
    const BIGNUM        *re  = NULL;
    const BIGNUM        *rd  = NULL;
    BIGNUM              *ver = NULL;
    BIGNUM              *n   = NULL;
    BIGNUM              *e   = NULL;
    BIGNUM              *d   = NULL;
    size_t               seqLen = 0;
    int                  eKnown = 0;
    RSA                 *rsa = d2i_RSAPrivateKey(NULL, &p, len);

    if (rsa != NULL) {
        if (p != end) {
            RSA_free(rsa);
            return NULL;
        }
        RSA_get0_factors(rsa, &pf, &qf);
        if (pf != NULL && !BN_is_zero(pf) && qf != NULL && !BN_is_zero(qf)) {
            return rsa;
        }
        RSA_get0_key(rsa, &rn, &re, &rd);
        n = (rn != NULL) ? BN_dup(rn) : NULL;
        e = (re != NULL) ? BN_dup(re) : NULL;
        d = (rd != NULL) ? BN_dup(rd) : NULL;
        if (n == NULL || e == NULL || d == NULL) {
            RSA_free(rsa);
            goto fail;
        }
        RSA_free(rsa);
    } else {
        ERR_clear_error();
        if (!derEnter(&q, end, 0x30, &seqLen) || seqLen != (size_t)(end - q)) {
            return NULL;
        }
        ver = derReadInteger(&q, end);
        if (ver == NULL) {
            return NULL;
        }
        BN_free(ver);
        n = derReadInteger(&q, end);
        e = (n != NULL) ? derReadInteger(&q, end) : NULL;
        d = (e != NULL) ? derReadInteger(&q, end) : NULL;
    }

    if (n == NULL || e == NULL || d == NULL) {
        goto fail;
    }
    eKnown = !BN_is_zero(e);
    if (!eKnown && !BN_set_word(e, DEFAULT_PUBLIC_EXPONENT)) {
        goto fail;
    }
    rsa = rsaFromNED(n, e, d);
    if (rsa != NULL && !eKnown) {
        RSA_set_flags(rsa, RSA_FLAG_NO_BLINDING);
    }
    return rsa;

fail:
    BN_free(n);
    BN_free(e);
    BN_clear_free(d);
    return NULL;
}

/* Wraps rsa in a new EVP_PKEY. Takes ownership of rsa. Returns 0 on failure. */
static jlong wrapRsaAsPkey(JNIEnv *env, RSA *rsa, const char *errorMsg)
{
    EVP_PKEY *pkey = EVP_PKEY_new();

    if (pkey == NULL || EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
        RSA_free(rsa);
        EVP_PKEY_free(pkey);
        osslCheckStatus();
        throwOSSLException(env, 0, errorMsg);
        return 0;
    }
    return (jlong)((intptr_t)pkey);
}

//============================================================================
// Key generation / import / export
//============================================================================

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    RSAKEY_generate
 * Signature: (JIJ)J
 */
JNIEXPORT jlong JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_RSAKEY_1generate(
    JNIEnv *env, jclass cls, jlong osslContextId, jint numBits, jlong e)
{
    EVP_PKEY_CTX *ctx  = NULL;
    EVP_PKEY     *pkey = NULL;
    BIGNUM       *bnE  = NULL;
    jlong         ret  = 0;

    (void)cls;
    (void)osslContextId;

    ERR_clear_error();

    if (numBits <= 0 || numBits > MAX_RSA_KEY_BITS
            || e < 3 || e > (jlong)UINT32_MAX || (e & 1) == 0) {
        throwOSSLException(env, 0, "RSAKEY_generate: invalid key size or public exponent");
        return 0;
    }

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0) {
        throwOSSLException(env, 0, "RSAKEY_generate: keygen init failed");
        goto cleanup;
    }
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, (int)numBits) <= 0) {
        throwOSSLException(env, 0, "RSAKEY_generate: set key size failed");
        goto cleanup;
    }
    bnE = BN_new();
    if (bnE == NULL || !BN_set_word(bnE, (BN_ULONG)e)) {
        throwOSSLException(env, 0, "RSAKEY_generate: set public exponent failed");
        goto cleanup;
    }
    if (EVP_PKEY_CTX_set1_rsa_keygen_pubexp(ctx, bnE) <= 0) {
        throwOSSLException(env, 0, "RSAKEY_generate: set public exponent failed");
        goto cleanup;
    }
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0 || pkey == NULL) {
        throwOSSLException(env, 0, "RSAKEY_generate: key generation failed");
        goto cleanup;
    }
    ret = (jlong)((intptr_t)pkey);
    pkey = NULL;

cleanup:
    osslCheckStatus();
    BN_free(bnE);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    RSAKEY_createPrivateKey
 * Signature: (J[B)J
 */
JNIEXPORT jlong JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_RSAKEY_1createPrivateKey(
    JNIEnv *env, jclass cls, jlong osslContextId, jbyteArray privateKeyBytes)
{
    PinnedArray pin = {0};
    RSA        *rsa = NULL;

    (void)cls;
    (void)osslContextId;

    ERR_clear_error();

    if (privateKeyBytes == NULL) {
        throwOSSLException(env, 0, "RSAKEY_createPrivateKey: key bytes are null");
        return 0;
    }
    if (!pinArray(env, &pin, privateKeyBytes, "RSAKEY_createPrivateKey: pin key bytes failed")) {
        return 0;
    }
    rsa = parseRsaPrivateKey((const unsigned char *)pin.p, (long)pin.len);
    unpinArray(env, &pin, 0, 1);

    if (rsa == NULL) {
        osslCheckStatus();
        throwOSSLException(env, 0, "RSAKEY_createPrivateKey: invalid private key encoding");
        return 0;
    }
    return wrapRsaAsPkey(env, rsa, "RSAKEY_createPrivateKey: EVP_PKEY assign failed");
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    RSAKEY_createPublicKey
 * Signature: (J[B)J
 */
JNIEXPORT jlong JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_RSAKEY_1createPublicKey(
    JNIEnv *env, jclass cls, jlong osslContextId, jbyteArray publicKeyBytes)
{
    PinnedArray          pin = {0};
    const unsigned char *p   = NULL;
    RSA                 *rsa = NULL;

    (void)cls;
    (void)osslContextId;

    ERR_clear_error();

    if (publicKeyBytes == NULL) {
        throwOSSLException(env, 0, "RSAKEY_createPublicKey: key bytes are null");
        return 0;
    }
    if (!pinArray(env, &pin, publicKeyBytes, "RSAKEY_createPublicKey: pin key bytes failed")) {
        return 0;
    }
    p   = (const unsigned char *)pin.p;
    rsa = d2i_RSAPublicKey(NULL, &p, (long)pin.len);
    if (rsa != NULL && p != (const unsigned char *)pin.p + pin.len) {
        RSA_free(rsa);
        rsa = NULL;
    }
    unpinArray(env, &pin, 0, 0);

    if (rsa == NULL) {
        osslCheckStatus();
        throwOSSLException(env, 0, "RSAKEY_createPublicKey: invalid public key encoding");
        return 0;
    }
    return wrapRsaAsPkey(env, rsa, "RSAKEY_createPublicKey: EVP_PKEY assign failed");
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    RSAKEY_getPrivateKeyBytes
 * Signature: (JJ)[B
 */
JNIEXPORT jbyteArray JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_RSAKEY_1getPrivateKeyBytes(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong rsaKeyId)
{
    EVP_PKEY      *pkey   = (EVP_PKEY *)((intptr_t)rsaKeyId);
    RSA           *rsa    = NULL;
    unsigned char *der    = NULL;
    jbyteArray     result = NULL;
    int            len    = 0;

    (void)cls;
    (void)osslContextId;

    ERR_clear_error();

    if (pkey == NULL || (rsa = EVP_PKEY_get1_RSA(pkey)) == NULL) {
        osslCheckStatus();
        throwOSSLException(env, 0, "RSAKEY_getPrivateKeyBytes: invalid RSA key");
        return NULL;
    }
    len = i2d_RSAPrivateKey(rsa, &der);
    RSA_free(rsa);
    if (len <= 0 || der == NULL) {
        osslCheckStatus();
        throwOSSLException(env, 0, "RSAKEY_getPrivateKeyBytes: encoding failed");
        return NULL;
    }

    result = (*env)->NewByteArray(env, len);
    if (result != NULL) {
        (*env)->SetByteArrayRegion(env, result, 0, len, (const jbyte *)der);
    }
    OPENSSL_clear_free(der, (size_t)len);
    return result;
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    RSAKEY_getPublicKeyBytes
 * Signature: (JJ)[B
 */
JNIEXPORT jbyteArray JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_RSAKEY_1getPublicKeyBytes(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong rsaKeyId)
{
    EVP_PKEY      *pkey   = (EVP_PKEY *)((intptr_t)rsaKeyId);
    RSA           *rsa    = NULL;
    unsigned char *der    = NULL;
    jbyteArray     result = NULL;
    int            len    = 0;

    (void)cls;
    (void)osslContextId;

    ERR_clear_error();

    if (pkey == NULL || (rsa = EVP_PKEY_get1_RSA(pkey)) == NULL) {
        osslCheckStatus();
        throwOSSLException(env, 0, "RSAKEY_getPublicKeyBytes: invalid RSA key");
        return NULL;
    }
    len = i2d_RSAPublicKey(rsa, &der);
    RSA_free(rsa);
    if (len <= 0 || der == NULL) {
        osslCheckStatus();
        throwOSSLException(env, 0, "RSAKEY_getPublicKeyBytes: encoding failed");
        return NULL;
    }

    result = (*env)->NewByteArray(env, len);
    if (result != NULL) {
        (*env)->SetByteArrayRegion(env, result, 0, len, (const jbyte *)der);
    }
    OPENSSL_free(der);
    return result;
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    RSAKEY_size
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_RSAKEY_1size(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong rsaKeyId)
{
    EVP_PKEY *pkey = (EVP_PKEY *)((intptr_t)rsaKeyId);

    (void)env;
    (void)cls;
    (void)osslContextId;

    return (pkey == NULL || EVP_PKEY_get_size(pkey) < 0) ? 0 : (jint)EVP_PKEY_get_size(pkey);
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    RSAKEY_delete
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_RSAKEY_1delete(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong rsaKeyId)
{
    (void)env;
    (void)cls;
    (void)osslContextId;

    EVP_PKEY_free((EVP_PKEY *)((intptr_t)rsaKeyId));
}

//============================================================================
// Raw RSA operations (NONEwithRSA signatures)
//============================================================================

typedef enum { RSA_OP_PRIVATE_ENCRYPT, RSA_OP_PUBLIC_DECRYPT } RsaRawOp;

/*
 * Runs a raw RSA operation with NoPadding or PKCS#1 v1.5 padding. The result
 * goes through a temporary buffer so the Java output array is only written
 * after its remaining size has been checked.
 */
static jint rsaRawOp(JNIEnv *env, RsaRawOp op, jlong keyId, jint paddingId,
                     jbyteArray in, jint inOff, jint inLen,
                     jbyteArray out, jint outOff, const char *name)
{
    EVP_PKEY      *pkey   = (EVP_PKEY *)((intptr_t)keyId);
    RSA           *rsa    = NULL;
    PinnedArray    inPin  = {0};
    unsigned char *tmp    = NULL;
    int            pad    = 0;
    int            size   = 0;
    int            r      = -1;
    jint           result = 0;

    ERR_clear_error();

    if (pkey == NULL || in == NULL || out == NULL) {
        throwOSSLException(env, 0, name);
        return 0;
    }
    if (paddingId == RSA_PADDING_ID_NONE) {
        pad = RSA_NO_PADDING;
    } else if (paddingId == RSA_PADDING_ID_PKCS1) {
        pad = RSA_PKCS1_PADDING;
    } else {
        throwOSSLException(env, 0, "Unsupported RSA padding for raw operation");
        return 0;
    }
    if (inLen <= 0 || !checkRange(env, in, inOff, inLen, "RSA input range invalid")) {
        if (inLen <= 0) {
            throwOSSLException(env, 0, "RSA input range invalid");
        }
        return 0;
    }
    if (outOff < 0 || outOff > (*env)->GetArrayLength(env, out)) {
        throwOSSLException(env, 0, "RSA output offset invalid");
        return 0;
    }

    rsa = EVP_PKEY_get1_RSA(pkey);
    if (rsa == NULL) {
        osslCheckStatus();
        throwOSSLException(env, 0, "RSA key is not valid for raw operation");
        return 0;
    }
    size = RSA_size(rsa);
    tmp  = (size > 0) ? (unsigned char *)mallocSafe(env, (size_t)size, "RSA buffer allocation failed") : NULL;
    if (tmp == NULL) {
        RSA_free(rsa);
        return 0;
    }
    if (!pinArray(env, &inPin, in, "RSA: pin input failed")) {
        goto cleanup;
    }

    if (op == RSA_OP_PRIVATE_ENCRYPT) {
        r = RSA_private_encrypt((int)inLen, (const unsigned char *)inPin.p + inOff, tmp, rsa, pad);
    } else {
        r = RSA_public_decrypt((int)inLen, (const unsigned char *)inPin.p + inOff, tmp, rsa, pad);
    }
    unpinArray(env, &inPin, 0, 1);

    if (r < 0) {
        osslCheckStatus();
        throwOSSLException(env, 0, "RSA raw operation failed");
        goto cleanup;
    }
    if (r > (*env)->GetArrayLength(env, out) - outOff) {
        throwOSSLException(env, 0, "RSA output buffer too small");
        goto cleanup;
    }
    (*env)->SetByteArrayRegion(env, out, outOff, r, (const jbyte *)tmp);
    result = (jint)r;

cleanup:
    OPENSSL_cleanse(tmp, (size_t)size);
    free(tmp);
    RSA_free(rsa);
    return result;
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    RSACIPHER_private_encrypt
 * Signature: (JJI[BII[BIZ)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_RSACIPHER_1private_1encrypt(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong rsaKeyId, jint rsaPaddingId,
    jbyteArray plaintext, jint plaintextOffset, jint plaintextLen,
    jbyteArray ciphertext, jint ciphertextOffset, jboolean convertKey)
{
    (void)cls;
    (void)osslContextId;
    (void)convertKey;

    return rsaRawOp(env, RSA_OP_PRIVATE_ENCRYPT, rsaKeyId, rsaPaddingId,
                    plaintext, plaintextOffset, plaintextLen,
                    ciphertext, ciphertextOffset, "RSACIPHER_private_encrypt: null argument");
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    RSACIPHER_public_decrypt
 * Signature: (JJI[BII[BI)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_RSACIPHER_1public_1decrypt(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong rsaKeyId, jint rsaPaddingId,
    jbyteArray ciphertext, jint ciphertextOffset, jint ciphertextLen,
    jbyteArray plaintext, jint plaintextOffset)
{
    (void)cls;
    (void)osslContextId;

    return rsaRawOp(env, RSA_OP_PUBLIC_DECRYPT, rsaKeyId, rsaPaddingId,
                    ciphertext, ciphertextOffset, ciphertextLen,
                    plaintext, plaintextOffset, "RSACIPHER_public_decrypt: null argument");
}

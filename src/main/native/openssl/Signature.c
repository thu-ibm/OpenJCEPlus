/*
 * Copyright IBM Corp. 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

/*
 * Generic signature entry points shared by all key types, plus RSA
 * PKCS#1 v1.5 signing/verification.
 *
 * SIGNATURE_sign / SIGNATURE_verify receive a live digest context and a key
 * handle (EVP_PKEY*). The key type selects the algorithm; only RSA is
 * implemented so far, other key types are rejected with an exception.
 *
 * RSA_sign / RSA_verify are used (rather than EVP_PKEY_sign) because they
 * accept n/e/d-only private keys and wrap the hash in a DigestInfo.
 */

#define OPENSSL_SUPPRESS_DEPRECATED

#include <jni.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/rsa.h>

#include "com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation.h"
#include "Utils.h"

/*
 * Finalizes mdCtx into hash and reports the digest NID.
 * Returns 1 on success, 0 on failure (exception thrown).
 */
static int finalizeDigest(JNIEnv *env, EVP_MD_CTX *mdCtx, unsigned char *hash,
                          unsigned int *hashLen, int *nid, const char *name)
{
    int size = EVP_MD_CTX_get_size(mdCtx);

    *nid = EVP_MD_CTX_get_type(mdCtx);
    if (*nid == NID_undef || size <= 0 || size > EVP_MAX_MD_SIZE) {
        throwOSSLException(env, 0, name);
        return 0;
    }
    *hashLen = (unsigned int)size;
    if (EVP_DigestFinal_ex(mdCtx, hash, hashLen) != 1) {
        osslCheckStatus();
        throwOSSLException(env, 0, name);
        return 0;
    }
    return 1;
}

/*
 * Signs hash with RSA PKCS#1 v1.5 and returns the signature as a new byte[].
 * Returns NULL with an exception pending on failure.
 */
static jbyteArray rsaSignHash(JNIEnv *env, EVP_PKEY *pkey, int nid,
                              const unsigned char *hash, unsigned int hashLen,
                              const char *name)
{
    RSA           *rsa    = NULL;
    unsigned char *sig    = NULL;
    unsigned int   sigLen = 0;
    jbyteArray     result = NULL;
    int            size   = 0;

    rsa = EVP_PKEY_get1_RSA(pkey);
    if (rsa == NULL) {
        osslCheckStatus();
        throwOSSLException(env, 0, name);
        return NULL;
    }
    size = RSA_size(rsa);
    if (size <= 0) {
        throwOSSLException(env, 0, name);
        goto cleanup;
    }
    sig = (unsigned char *)mallocSafe(env, (size_t)size, "RSA signature buffer allocation failed");
    if (sig == NULL) {
        goto cleanup;
    }
    sigLen = (unsigned int)size;
    if (RSA_sign(nid, hash, hashLen, sig, &sigLen, rsa) != 1) {
        osslCheckStatus();
        throwOSSLException(env, 0, name);
        goto cleanup;
    }
    result = (*env)->NewByteArray(env, (jsize)sigLen);
    if (result != NULL) {
        (*env)->SetByteArrayRegion(env, result, 0, (jsize)sigLen, (const jbyte *)sig);
    }

cleanup:
    free(sig);
    RSA_free(rsa);
    return result;
}

/*
 * Verifies an RSA PKCS#1 v1.5 signature over hash.
 * A signature that does not verify returns JNI_FALSE without an exception.
 */
static jboolean rsaVerifyHash(JNIEnv *env, EVP_PKEY *pkey, int nid,
                              const unsigned char *hash, unsigned int hashLen,
                              jbyteArray sigBytes, const char *name)
{
    RSA        *rsa      = NULL;
    PinnedArray sigPin   = {0};
    jboolean    verified = JNI_FALSE;

    rsa = EVP_PKEY_get1_RSA(pkey);
    if (rsa == NULL) {
        osslCheckStatus();
        throwOSSLException(env, 0, name);
        return JNI_FALSE;
    }
    if (!pinArray(env, &sigPin, sigBytes, name)) {
        RSA_free(rsa);
        return JNI_FALSE;
    }
    verified = (RSA_verify(nid, hash, hashLen, (const unsigned char *)sigPin.p,
                           (unsigned int)sigPin.len, rsa) == 1) ? JNI_TRUE : JNI_FALSE;
    /* A failed verification is a normal result, not an error to report. */
    ERR_clear_error();
    unpinArray(env, &sigPin, 0, 0);
    RSA_free(rsa);
    return verified;
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    SIGNATURE_sign
 * Signature: (JJJZ)[B
 */
JNIEXPORT jbyteArray JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_SIGNATURE_1sign(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong digestId, jlong pkeyId, jboolean convert)
{
    EVP_MD_CTX   *mdCtx = (EVP_MD_CTX *)((intptr_t)digestId);
    EVP_PKEY     *pkey  = (EVP_PKEY *)((intptr_t)pkeyId);
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int  hashLen = 0;
    int           nid     = 0;
    jbyteArray    result  = NULL;

    (void)cls;
    (void)osslContextId;
    (void)convert;

    ERR_clear_error();

    if (mdCtx == NULL || pkey == NULL) {
        throwOSSLException(env, 0, "SIGNATURE_sign: invalid digest or key handle");
        return NULL;
    }
    if (EVP_PKEY_get_base_id(pkey) != EVP_PKEY_RSA) {
        throwOSSLException(env, 0, "SIGNATURE_sign: unsupported key type");
        return NULL;
    }
    if (finalizeDigest(env, mdCtx, hash, &hashLen, &nid, "SIGNATURE_sign: digest finalization failed")) {
        result = rsaSignHash(env, pkey, nid, hash, hashLen, "SIGNATURE_sign: RSA signing failed");
    }
    OPENSSL_cleanse(hash, sizeof(hash));
    return result;
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    SIGNATURE_verify
 * Signature: (JJJ[B)Z
 */
JNIEXPORT jboolean JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_SIGNATURE_1verify(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong digestId, jlong pkeyId, jbyteArray sigBytes)
{
    EVP_MD_CTX   *mdCtx = (EVP_MD_CTX *)((intptr_t)digestId);
    EVP_PKEY     *pkey  = (EVP_PKEY *)((intptr_t)pkeyId);
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int  hashLen  = 0;
    int           nid      = 0;
    jboolean      verified = JNI_FALSE;

    (void)cls;
    (void)osslContextId;

    ERR_clear_error();

    if (mdCtx == NULL || pkey == NULL || sigBytes == NULL) {
        throwOSSLException(env, 0, "SIGNATURE_verify: invalid digest, key or signature");
        return JNI_FALSE;
    }
    if (EVP_PKEY_get_base_id(pkey) != EVP_PKEY_RSA) {
        throwOSSLException(env, 0, "SIGNATURE_verify: unsupported key type");
        return JNI_FALSE;
    }
    if (finalizeDigest(env, mdCtx, hash, &hashLen, &nid, "SIGNATURE_verify: digest finalization failed")) {
        verified = rsaVerifyHash(env, pkey, nid, hash, hashLen, sigBytes,
                                 "SIGNATURE_verify: RSA verification failed");
    }
    OPENSSL_cleanse(hash, sizeof(hash));
    return verified;
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    RSASSL_SIGNATURE_sign
 * Signature: (J[BJ)[B
 *
 * Signs a pre-computed 36-byte MD5+SHA-1 digest (legacy SSL/TLS).
 */
JNIEXPORT jbyteArray JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_RSASSL_1SIGNATURE_1sign(
    JNIEnv *env, jclass cls, jlong osslContextId, jbyteArray digest, jlong rsaKeyId)
{
    EVP_PKEY   *pkey   = (EVP_PKEY *)((intptr_t)rsaKeyId);
    PinnedArray pin    = {0};
    jbyteArray  result = NULL;

    (void)cls;
    (void)osslContextId;

    ERR_clear_error();

    if (pkey == NULL || digest == NULL) {
        throwOSSLException(env, 0, "RSASSL_SIGNATURE_sign: null argument");
        return NULL;
    }
    if (!pinArray(env, &pin, digest, "RSASSL_SIGNATURE_sign: pin digest failed")) {
        return NULL;
    }
    result = rsaSignHash(env, pkey, NID_md5_sha1, (const unsigned char *)pin.p,
                         (unsigned int)pin.len, "RSASSL_SIGNATURE_sign: RSA signing failed");
    unpinArray(env, &pin, 0, 0);
    return result;
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    RSASSL_SIGNATURE_verify
 * Signature: (J[BJ[BZ)Z
 */
JNIEXPORT jboolean JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_RSASSL_1SIGNATURE_1verify(
    JNIEnv *env, jclass cls, jlong osslContextId, jbyteArray digest, jlong rsaKeyId,
    jbyteArray sigBytes, jboolean convert)
{
    EVP_PKEY   *pkey     = (EVP_PKEY *)((intptr_t)rsaKeyId);
    PinnedArray pin      = {0};
    jboolean    verified = JNI_FALSE;

    (void)cls;
    (void)osslContextId;
    (void)convert;

    ERR_clear_error();

    if (pkey == NULL || digest == NULL || sigBytes == NULL) {
        throwOSSLException(env, 0, "RSASSL_SIGNATURE_verify: null argument");
        return JNI_FALSE;
    }
    if (!pinArray(env, &pin, digest, "RSASSL_SIGNATURE_verify: pin digest failed")) {
        return JNI_FALSE;
    }
    verified = rsaVerifyHash(env, pkey, NID_md5_sha1, (const unsigned char *)pin.p,
                             (unsigned int)pin.len, sigBytes,
                             "RSASSL_SIGNATURE_verify: RSA verification failed");
    unpinArray(env, &pin, 0, 0);
    return verified;
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    PKEY_delete
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_PKEY_1delete(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong pkeyId)
{
    (void)env;
    (void)cls;
    (void)osslContextId;

    EVP_PKEY_free((EVP_PKEY *)((intptr_t)pkeyId));
}

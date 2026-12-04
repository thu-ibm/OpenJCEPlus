/*
 * Copyright IBM Corp. 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

#include <jni.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/proverr.h>

#include "com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation.h"
#include "Utils.h"

/* GCM constants */
#define MIN_GCM_TAG_SIZE 4
#define MAX_GCM_TAG_SIZE 16
#define MAX_GCM_IV_SIZE  1024
#define MIN_GCM_IV_SIZE  1
#define DEFAULT_GCM_IV_LENGTH 12
#define OPENSSL_TAG_MISMATCH_ERROR -6

/* Validates the AAD arguments. Returns 1 if valid, 0 otherwise (exception thrown). */
static int checkAad(JNIEnv *env, jbyteArray aad, jint aadLen, const char *msg)
{
    if (aadLen < 0 || (aad == NULL && aadLen > 0)) {
        throwOSSLException(env, 0, msg);
        return 0;
    }
    if (aadLen > 0) {
        return checkRange(env, aad, 0, aadLen, msg);
    }
    return 1;
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    GCM_init
 * Signature: (JJII[B[BI)V
 */
JNIEXPORT void JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_GCM_1init(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong cipherId, jint encrypt,
    jbyteArray key, jbyteArray iv, jint tagLen)
{
    CipherContext  *cipherCtx   = (CipherContext *)((intptr_t)cipherId);
    EVP_CIPHER_CTX *ctx         = NULL;
    PinnedArray     keyPin      = {0};
    PinnedArray     ivPin       = {0};
    jsize           keyLen      = 0;
    jsize           ivLen       = 0;
    int             expectedKey = 0;
    int             encryptFlag = 0;

    (void)cls;
    (void)osslContextId;

    ERR_clear_error();

    if (cipherCtx == NULL || cipherCtx->ctx == NULL || cipherCtx->cipher == NULL) {
        throwOSSLException(env, 0, "GCM_init: invalid cipher context");
        goto cleanup;
    }

    /* Invalidate any previous state; set again only on full success. */
    cipherCtx->tagLen = 0;

    /* Validate tag length (must be in range 4-16) */
    if (tagLen < MIN_GCM_TAG_SIZE || tagLen > MAX_GCM_TAG_SIZE) {
        throwOSSLException(env, 0, "Invalid GCM tag length: must be 4-16 bytes");
        goto cleanup;
    }

    if (key == NULL) {
        throwOSSLException(env, 0, "GCM_init: key is null");
        goto cleanup;
    }
    keyLen      = (*env)->GetArrayLength(env, key);
    expectedKey = EVP_CIPHER_get_key_length(cipherCtx->cipher);
    if (expectedKey <= 0 || keyLen != expectedKey) {
        throwOSSLException(env, 0, "Invalid GCM key length for selected cipher");
        goto cleanup;
    }

    if (iv == NULL) {
        throwOSSLException(env, 0, "GCM_init: iv is null");
        goto cleanup;
    }
    ivLen = (*env)->GetArrayLength(env, iv);
    if (ivLen < MIN_GCM_IV_SIZE || ivLen > MAX_GCM_IV_SIZE) {
        throwOSSLException(env, 0, "Invalid GCM IV length: must be 1-1024 bytes");
        goto cleanup;
    }

    if (!pinArray(env, &keyPin, key, "GCM_init: GetByteArrayElements key failed")) {
        goto cleanup;
    }
    if (!pinArray(env, &ivPin, iv, "GCM_init: GetByteArrayElements IV failed")) {
        goto cleanup;
    }

    ctx = cipherCtx->ctx;
    encryptFlag = (encrypt != 0) ? 1 : 0;

    /* Reset context to ensure clean state when reinitializing a cached context */
    if (EVP_CIPHER_CTX_reset(ctx) != 1) {
        throwOSSLException(env, 0, "Failed to reset GCM cipher context");
        osslCheckStatus();
        goto cleanup;
    }

    if (EVP_CipherInit_ex(ctx, cipherCtx->cipher, NULL, NULL, NULL, encryptFlag) != 1) {
        throwOSSLException(env, 0, "OpenSSL Failed to initialize GCM cipher");
        osslCheckStatus();
        goto cleanup;
    }

    /* Set IV length if not default (12 bytes) */
    if (ivLen != DEFAULT_GCM_IV_LENGTH) {
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)ivLen, NULL) != 1) {
            throwOSSLException(env, 0, "OpenSSL Failed to set GCM IV length");
            osslCheckStatus();
            goto cleanup;
        }
    }

    if (EVP_CipherInit_ex(ctx, NULL, NULL, (const unsigned char *)keyPin.p,
                          (const unsigned char *)ivPin.p, encryptFlag) != 1) {
        throwOSSLException(env, 0, "OpenSSL Failed to set GCM key and IV");
        osslCheckStatus();
        goto cleanup;
    }

    cipherCtx->tagLen = (int)tagLen;

cleanup:
    /* Key and IV copies made by the JVM are zeroed before being freed. */
    unpinArray(env, &keyPin, 0, 1);
    unpinArray(env, &ivPin, 0, 1);
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    GCM_update
 * Signature: (JJII[BII[BII[BI)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_GCM_1update(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong cipherId, jint encrypt,
    jbyteArray input, jint inputOffset, jint inputLen, jbyteArray output,
    jint outputOffset, jbyteArray aad, jint aadLen)
{
    CipherContext  *cipherCtx    = (CipherContext *)((intptr_t)cipherId);
    EVP_CIPHER_CTX *ctx          = NULL;
    PinnedArray     inPin        = {0};
    PinnedArray     outPin       = {0};
    PinnedArray     aadPin       = {0};
    int             outLen       = 0;
    int             totalOutLen  = 0;
    int             returnResult = -1;

    (void)cls;
    (void)osslContextId;

    ERR_clear_error();

    if (cipherCtx == NULL || cipherCtx->ctx == NULL || cipherCtx->cipher == NULL) {
        throwOSSLException(env, 0, "GCM_update: invalid cipher context");
        goto cleanup;
    }

    if (cipherCtx->tagLen == 0) {
        throwOSSLException(env, 0, "GCM_update: cipher context not initialised");
        goto cleanup;
    }

    /* The direction must match the one given to GCM_init. */
    if ((EVP_CIPHER_CTX_is_encrypting(cipherCtx->ctx) != 0) != (encrypt != 0)) {
        throwOSSLException(env, 0, "GCM_update: direction does not match GCM_init");
        goto cleanup;
    }

    if (!checkAad(env, aad, aadLen, "GCM_update: invalid AAD range")) {
        goto cleanup;
    }

    if (inputLen < 0) {
        throwOSSLException(env, 0, "GCM_update: negative input length");
        goto cleanup;
    }

    if (inputLen > 0) {
        if (!checkRange(env, input, inputOffset, inputLen, "GCM_update: invalid input range") ||
            !checkRange(env, output, outputOffset, inputLen, "GCM_update: output buffer too small")) {
            goto cleanup;
        }
    }

    ctx = cipherCtx->ctx;

    /* Process AAD if present */
    if (aadLen > 0) {
        if (!pinArray(env, &aadPin, aad, "GCM_update: GetByteArrayElements AAD failed")) {
            goto cleanup;
        }
        outLen = 0;
        if (EVP_CipherUpdate(ctx, NULL, &outLen, (const unsigned char *)aadPin.p, (int)aadLen) != 1) {
            throwOSSLException(env, 0, "Failed to process AAD");
            osslCheckStatus();
            goto cleanup;
        }
    }

    if (inputLen > 0) {
        if (!pinArray(env, &inPin, input, "GCM_update: GetByteArrayElements input failed") ||
            !pinArray(env, &outPin, output, "GCM_update: GetByteArrayElements output failed")) {
            goto cleanup;
        }
        outLen = 0;
        if (EVP_CipherUpdate(ctx, (unsigned char *)(outPin.p + outputOffset), &outLen,
                             (const unsigned char *)(inPin.p + inputOffset), (int)inputLen) != 1) {
            throwOSSLException(env, 0, "Failed to update GCM cipher");
            osslCheckStatus();
            goto cleanup;
        }
        totalOutLen += outLen;
    }

    returnResult = totalOutLen;

cleanup:
    unpinArray(env, &aadPin, 0, 0);
    unpinArray(env, &inPin, 0, 1);
    unpinArray(env, &outPin, returnResult >= 0, 1);
    return (jint)returnResult;
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    GCM_encryptFinal
 * Signature: (JJ[BII[BII[BIII)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_GCM_1encryptFinal(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong cipherId, jbyteArray input,
    jint inputOffset, jint inputLen, jbyteArray output, jint outputOffset,
    jbyteArray aad, jint aadLen, jint tagLen)
{
    CipherContext  *cipherCtx          = (CipherContext *)((intptr_t)cipherId);
    EVP_CIPHER_CTX *ctx                = NULL;
    PinnedArray     inPin              = {0};
    PinnedArray     outPin             = {0};
    PinnedArray     aadPin             = {0};
    int             outLen             = 0;
    int             totalOutLen        = 0;
    int             finalLen           = 0;
    int             requiredOutputSize = 0;
    unsigned char   tagBuf[MAX_GCM_TAG_SIZE];
    int             returnResult       = -1;

    (void)cls;
    (void)osslContextId;

    ERR_clear_error();

    if (cipherCtx == NULL || cipherCtx->ctx == NULL || cipherCtx->cipher == NULL) {
        throwOSSLException(env, 0, "GCM_encryptFinal: invalid cipher context");
        goto cleanup;
    }

    if (cipherCtx->tagLen == 0) {
        throwOSSLException(env, 0, "GCM_encryptFinal: cipher context not initialised");
        goto cleanup;
    }

    if (tagLen != cipherCtx->tagLen) {
        throwOSSLException(env, 0,
                           "GCM tagLen mismatch: encryptFinal tagLen differs from GCM_init tagLen");
        goto cleanup;
    }

    if (inputLen < 0) {
        throwOSSLException(env, 0, "GCM_encryptFinal: negative input length");
        goto cleanup;
    }
    if ((jlong)inputLen + (jlong)tagLen > (jlong)INT_MAX) {
        throwOSSLException(env, 0, "Output buffer size overflow: inputLen + tagLen exceeds INT_MAX");
        goto cleanup;
    }
    requiredOutputSize = (int)(inputLen + tagLen);

    if (!checkRange(env, output, outputOffset, requiredOutputSize,
                    "GCM_encryptFinal: output buffer too small or invalid offset") ||
        !checkAad(env, aad, aadLen, "GCM_encryptFinal: invalid AAD range")) {
        goto cleanup;
    }

    if (inputLen > 0) {
        if (!checkRange(env, input, inputOffset, inputLen, "GCM_encryptFinal: invalid input range")) {
            goto cleanup;
        }
    }

    ctx = cipherCtx->ctx;
    cipherCtx->tagLen = 0;  /* context is consumed by this call; re-init required */

    /* Process AAD if present */
    if (aadLen > 0) {
        if (!pinArray(env, &aadPin, aad, "GCM_encryptFinal: GetByteArrayElements AAD failed")) {
            goto cleanup;
        }
        outLen = 0;
        if (EVP_CipherUpdate(ctx, NULL, &outLen, (const unsigned char *)aadPin.p, (int)aadLen) != 1) {
            throwOSSLException(env, 0, "Failed to process AAD");
            osslCheckStatus();
            goto cleanup;
        }
    }

    if (!pinArray(env, &outPin, output, "GCM_encryptFinal: GetByteArrayElements output failed")) {
        goto cleanup;
    }

    if (inputLen > 0) {
        if (!pinArray(env, &inPin, input, "GCM_encryptFinal: GetByteArrayElements input failed")) {
            goto cleanup;
        }
        outLen = 0;
        if (EVP_CipherUpdate(ctx, (unsigned char *)(outPin.p + outputOffset),
                             &outLen, (const unsigned char *)(inPin.p + inputOffset), (int)inputLen) != 1) {
            throwOSSLException(env, 0, "Failed to process final input");
            osslCheckStatus();
            goto cleanup;
        }
        totalOutLen += outLen;
    }

    finalLen = 0;
    if (EVP_CipherFinal_ex(ctx, (unsigned char *)(outPin.p + outputOffset + totalOutLen),
                           &finalLen) != 1) {
        throwOSSLException(env, 0, "Failed to finalize GCM cipher");
        osslCheckStatus();
        goto cleanup;
    }
    totalOutLen += finalLen;
    if (totalOutLen < 0 || totalOutLen > inputLen) {
        throwOSSLException(env, 0, "GCM_encryptFinal: unexpected output length from EVP_CipherFinal_ex");
        goto cleanup;
    }

    /* Get authentication tag and append to output */
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, (int)tagLen, tagBuf) != 1) {
        throwOSSLException(env, 0, "Failed to get authentication tag");
        osslCheckStatus();
        goto cleanup;
    }
    memcpy(outPin.p + outputOffset + totalOutLen, tagBuf, (size_t)tagLen);
    totalOutLen += tagLen;

    returnResult = totalOutLen;

cleanup:
    /* The context is consumed; drop the key schedule now rather than at the next init. */
    if (ctx != NULL) {
        EVP_CIPHER_CTX_reset(ctx);
    }
    unpinArray(env, &aadPin, 0, 0);
    unpinArray(env, &inPin, 0, 1);   /* plaintext copy */
    unpinArray(env, &outPin, returnResult >= 0, 1);
    return (jint)returnResult;
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    GCM_decryptFinal
 * Signature: (JJ[BII[BII[BIII)I
 */
JNIEXPORT jint JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_GCM_1decryptFinal(
    JNIEnv *env, jclass cls, jlong osslContextId, jlong cipherId, jbyteArray input,
    jint inputOffset, jint inputLen, jbyteArray output, jint outputOffset,
    jbyteArray aad, jint aadLen, jint tagLen)
{
    CipherContext  *cipherCtx      = (CipherContext *)((intptr_t)cipherId);
    EVP_CIPHER_CTX *ctx            = NULL;
    PinnedArray     inPin          = {0};
    PinnedArray     outPin         = {0};
    PinnedArray     aadPin         = {0};
    unsigned char   emptyOut[1]    = {0};
    unsigned char  *outPtr         = emptyOut;
    int             actualInputLen = 0;
    int             outLen         = 0;
    int             totalOutLen    = 0;
    int             finalLen       = 0;
    int             returnResult   = -1;

    (void)cls;
    (void)osslContextId;

    ERR_clear_error();

    if (cipherCtx == NULL || cipherCtx->ctx == NULL || cipherCtx->cipher == NULL) {
        throwOSSLException(env, 0, "GCM_decryptFinal: invalid cipher context");
        goto cleanup;
    }

    if (cipherCtx->tagLen == 0) {
        throwOSSLException(env, 0, "GCM_decryptFinal: cipher context not initialised");
        goto cleanup;
    }

    if (tagLen != cipherCtx->tagLen) {
        throwOSSLException(env, 0,
                           "GCM tagLen mismatch: decryptFinal tagLen differs from GCM_init tagLen");
        goto cleanup;
    }

    if (inputLen < tagLen) {
        throwOSSLException(env, 0, "Input length less than tag length");
        goto cleanup;
    }
    actualInputLen = inputLen - tagLen;

    /* Validate every argument before touching the OpenSSL context. */
    if (!checkRange(env, output, outputOffset, actualInputLen,
                    "GCM_decryptFinal: output buffer too small or invalid offset") ||
        !checkRange(env, input, inputOffset, inputLen, "GCM_decryptFinal: invalid input range") ||
        !checkAad(env, aad, aadLen, "GCM_decryptFinal: invalid AAD range")) {
        goto cleanup;
    }

    ctx = cipherCtx->ctx;
    cipherCtx->tagLen = 0;  /* context is consumed by this call; re-init required */

    /* Process AAD if present */
    if (aadLen > 0) {
        if (!pinArray(env, &aadPin, aad, "GCM_decryptFinal: GetByteArrayElements AAD failed")) {
            goto cleanup;
        }
        outLen = 0;
        if (EVP_CipherUpdate(ctx, NULL, &outLen, (const unsigned char *)aadPin.p, (int)aadLen) != 1) {
            throwOSSLException(env, 0, "Failed to process AAD");
            osslCheckStatus();
            goto cleanup;
        }
    }

    if (!pinArray(env, &inPin, input, "GCM_decryptFinal: GetByteArrayElements input failed")) {
        goto cleanup;
    }

    /* Extract and set tag for verification (must be done before ciphertext update) */
    {
        unsigned char *tag = (unsigned char *)(inPin.p + inputOffset + actualInputLen);
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)tagLen, tag) != 1) {
            throwOSSLException(env, 0, "Failed to set GCM tag");
            osslCheckStatus();
            goto cleanup;
        }
    }

    if (actualInputLen > 0) {
        if (!pinArray(env, &outPin, output, "GCM_decryptFinal: GetByteArrayElements output failed")) {
            goto cleanup;
        }
        outPtr = (unsigned char *)(outPin.p + outputOffset);

        outLen = 0;
        if (EVP_CipherUpdate(ctx, outPtr, &outLen,
                             (const unsigned char *)(inPin.p + inputOffset),
                             actualInputLen) != 1) {
            throwOSSLException(env, 0, "Failed to process final input");
            osslCheckStatus();
            goto cleanup;
        }
        totalOutLen += outLen;
    } else {
        /* Zero-length ciphertext: still need a CipherUpdate call so that
         * OpenSSL finalises its internal GCM state before tag verification. */
        outLen = 0;
        if (EVP_CipherUpdate(ctx, outPtr, &outLen, NULL, 0) != 1) {
            throwOSSLException(env, 0, "Failed to process zero-length input");
            osslCheckStatus();
            goto cleanup;
        }
    }

    finalLen = 0;
    if (EVP_CipherFinal_ex(ctx, outPtr + totalOutLen, &finalLen) != 1) {
        throwOSSLException(env, 0, "GCM tag verification failed");
        osslCheckStatus();
        returnResult = OPENSSL_TAG_MISMATCH_ERROR;
        goto cleanup;
    }
    totalOutLen += finalLen;
    if (totalOutLen < 0 || totalOutLen > actualInputLen) {
        throwOSSLException(env, 0, "GCM_decryptFinal: unexpected output length from EVP_CipherFinal_ex");
        goto cleanup;
    }

    returnResult = totalOutLen;

cleanup:
    /* The context is consumed; drop the key schedule now rather than at the next init. */
    if (ctx != NULL) {
        EVP_CIPHER_CTX_reset(ctx);
    }
    /* Do not leave unauthenticated plaintext in a directly pinned output array. */
    if (returnResult < 0 && outPin.p != NULL && outPin.isCopy == JNI_FALSE) {
        OPENSSL_cleanse(outPin.p + outputOffset, (size_t)actualInputLen);
    }
    unpinArray(env, &aadPin, 0, 0);
    unpinArray(env, &inPin, 0, 1);
    unpinArray(env, &outPin, returnResult >= 0, 1);  /* plaintext copy */
    return (jint)returnResult;
}

/*
 * Copyright IBM Corp. 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

/*
 * AES Key Wrap (RFC 3394) and AES Key Wrap with Padding (RFC 5649)
 * through the OpenSSL EVP interface. The operation is stateless and
 * one-shot, so the default OpenSSL library context is used.
 */

#include <jni.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include "com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation.h"
#include "Utils.h"

#define KEYWRAP_TYPE_WRAP    1
#define KEYWRAP_TYPE_PADDING 4

/* Returns the EVP cipher name for the KEK length, or NULL if unsupported. */
static const char *getKeyWrapCipherName(jsize kekLen, int padding)
{
    switch (kekLen) {
    case 16:
        return padding ? "id-aes128-wrap-pad" : "id-aes128-wrap";
    case 24:
        return padding ? "id-aes192-wrap-pad" : "id-aes192-wrap";
    case 32:
        return padding ? "id-aes256-wrap-pad" : "id-aes256-wrap";
    default:
        return NULL;
    }
}

/*
 * Class:     com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation
 * Method:    CIPHER_KeyWraporUnwrap
 * Signature: (J[B[BI)[B
 *
 * type bit 0 set: wrap, clear: unwrap
 * type bit 2 set: with padding (RFC 5649), clear: RFC 3394
 */
JNIEXPORT jbyteArray JNICALL
Java_com_ibm_crypto_plus_provider_openssl_NativeOpenSSLImplementation_CIPHER_1KeyWraporUnwrap(
    JNIEnv *env, jclass cls, jlong osslContextId, jbyteArray key,
    jbyteArray KEK, jint type)
{
    static const char *functionName = "NativeOpenSSLImplementation.CIPHER_KeyWraporUnwrap";

    int             wrap      = (type & KEYWRAP_TYPE_WRAP) != 0;
    int             padding   = (type & KEYWRAP_TYPE_PADDING) != 0;
    const char     *cipherName = NULL;
    EVP_CIPHER     *cipher    = NULL;
    EVP_CIPHER_CTX *ctx       = NULL;
    jbyte          *inBytes   = NULL;
    jbyte          *kekBytes  = NULL;
    unsigned char  *out       = NULL;
    jbyteArray      result    = NULL;
    jsize           inLen     = 0;
    jsize           kekLen    = 0;
    size_t          outCap    = 0;
    int             outLen    = 0;
    int             finalLen  = 0;
    int             ok        = 0;

    (void)cls;
    (void)osslContextId;

    gslogFunctionEntry(functionName);

    if (key == NULL || KEK == NULL) {
        throwOSSLException(env, 0, "Key wrap input or KEK is null");
        goto cleanup;
    }

    inLen  = (*env)->GetArrayLength(env, key);
    kekLen = (*env)->GetArrayLength(env, KEK);

    cipherName = getKeyWrapCipherName(kekLen, padding);
    if (cipherName == NULL) {
        throwOSSLException(env, 0, "Unsupported KEK length for AES key wrap");
        goto cleanup;
    }

    inBytes = getByteArrayElementsSafe(env, key, "Failed to get key bytes");
    if (inBytes == NULL) {
        goto cleanup;
    }
    kekBytes = getByteArrayElementsSafe(env, KEK, "Failed to get KEK bytes");
    if (kekBytes == NULL) {
        goto cleanup;
    }

    /* wrap: up to inLen + 8 (+7 rounding when padding); unwrap: <= inLen */
    outCap = (size_t)inLen + 16;
    out    = (unsigned char *)mallocSafe(env, outCap, "Failed to allocate key wrap output buffer");
    if (out == NULL) {
        goto cleanup;
    }

    cipher = EVP_CIPHER_fetch(NULL, cipherName, NULL);
    if (cipher == NULL) {
        throwOSSLException(env, 0, "EVP_CIPHER_fetch failed for AES key wrap");
        goto cleanup;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        throwOSSLException(env, 0, "EVP_CIPHER_CTX_new failed");
        goto cleanup;
    }

    /* Must be set before init, otherwise OpenSSL rejects the wrap ciphers. */
    EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);

    if (wrap) {
        if (EVP_EncryptInit_ex(ctx, cipher, NULL, (const unsigned char *)kekBytes, NULL) != 1) {
            throwOSSLException(env, 0, "EVP_EncryptInit_ex failed for key wrap");
            goto cleanup;
        }
        if (EVP_EncryptUpdate(ctx, out, &outLen, (const unsigned char *)inBytes, inLen) != 1) {
            throwOSSLException(env, 0, "EVP_EncryptUpdate failed for key wrap");
            goto cleanup;
        }
        if (EVP_EncryptFinal_ex(ctx, out + outLen, &finalLen) != 1) {
            throwOSSLException(env, 0, "EVP_EncryptFinal_ex failed for key wrap");
            goto cleanup;
        }
    } else {
        if (EVP_DecryptInit_ex(ctx, cipher, NULL, (const unsigned char *)kekBytes, NULL) != 1) {
            throwOSSLException(env, 0, "EVP_DecryptInit_ex failed for key unwrap");
            goto cleanup;
        }
        if (EVP_DecryptUpdate(ctx, out, &outLen, (const unsigned char *)inBytes, inLen) != 1) {
            throwOSSLException(env, 0, "EVP_DecryptUpdate failed for key unwrap");
            goto cleanup;
        }
        if (EVP_DecryptFinal_ex(ctx, out + outLen, &finalLen) != 1) {
            throwOSSLException(env, 0, "EVP_DecryptFinal_ex failed for key unwrap");
            goto cleanup;
        }
    }

    if (outLen < 0 || finalLen < 0 || outLen > (int)outCap - finalLen) {
        throwOSSLException(env, 0, "Key wrap output length overflow");
        goto cleanup;
    }
    result = (*env)->NewByteArray(env, outLen + finalLen);
    if (result == NULL) {
        throwOSSLException(env, 0, "Failed to allocate key wrap result array");
        goto cleanup;
    }
    (*env)->SetByteArrayRegion(env, result, 0, outLen + finalLen, (const jbyte *)out);
    ok = 1;

cleanup:
    if (!ok) {
        ERR_clear_error();
        result = NULL;
    }
    if (out != NULL) {
        OPENSSL_cleanse(out, outCap);
        FREE_N_NULL(out);
    }
    if (ctx != NULL) {
        EVP_CIPHER_CTX_free(ctx);
    }
    if (cipher != NULL) {
        EVP_CIPHER_free(cipher);
    }
    /* Zero key material before releasing — JVM may have given us a copy. */
    if (inBytes != NULL) {
        OPENSSL_cleanse(inBytes, (size_t)inLen);
    }
    releaseByteArrayElements(env, key, inBytes, JNI_ABORT);
    if (kekBytes != NULL) {
        OPENSSL_cleanse(kekBytes, (size_t)kekLen);
    }
    releaseByteArrayElements(env, KEK, kekBytes, JNI_ABORT);

    gslogFunctionExit(functionName);
    return result;
}

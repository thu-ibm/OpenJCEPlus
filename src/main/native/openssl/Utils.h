/*
 * Copyright IBM Corp. 2023, 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

#ifndef _UTILS_H
#define _UTILS_H

#include <jni.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>

#define DIGEST_INTERNAL_SUCCESS 0
#define FAIL_DIGEST_FINAL -1
#define FAIL_DIGEST_INIT -2
#define FAIL_DIGEST_UPDATE -3

#define CIPHER_INTERNAL_SUCCESS 0
#define FAIL_CIPHER_INTERNAL_ENCRYPTUPDATE -1
#define FAIL_CIPHER_INTERNAL_ENCRYPTFINAL -2
#define FAIL_CIPHER_INTERNAL_DECRYPTUPDATE -3
#define FAIL_CIPHER_INTERNAL_DECRYPTFINAL -4
#define FAIL_CIPHER_INTERNAL_DECRYPTFINAL_BAD_PADDING_ERROR -5

#define HMAC_INTERNAL_SUCCESS 0
#define FAIL_HMAC_INTERNAL_INIT -1
#define FAIL_HMAC_INTERNAL_UPDATE -2
#define FAIL_HMAC_INTERNAL_DOFINAL -3

#define FREE_N_NULL(_ptr) \
    if ((_ptr) != NULL) { \
        free((_ptr));     \
        (_ptr) = NULL;    \
    }

extern int debug;

int gslogFunctionEntry(const char* functionName);
int gslogError(const char* formatString, ...);
int gslogMessage(const char* formatString, ...);
int gslogMessagePrefix(const char* formatString, ...);
int gslogMessageHex(char byte[], int offset, int length, int spaceAfter,
                    int newlineAfter, char* newlinePrefix);
int gslogFunctionExit(const char* functionName);

void osslCheckStatus(void);

//============================================================================
// Exception handling
//============================================================================

void throwOSSLException(JNIEnv *env, int code, const char *msg);

//============================================================================
// String helpers
//============================================================================

const char *getStringUTFCharsSafe(JNIEnv *env, jstring javaString, const char *errorMsg);
void releaseStringUTFChars(JNIEnv *env, jstring javaString, const char *str);

//============================================================================
// Byte array helpers
//============================================================================

jbyte *getByteArrayElementsSafe(JNIEnv *env, jbyteArray array, const char *errorMsg);
void releaseByteArrayElements(JNIEnv *env, jbyteArray array, jbyte *bytes, jint mode);

/*
 * A pinned Java byte array, tracking whether the JVM handed us a copy.
 * Initialise with {0} before use.
 */
typedef struct {
    jbyteArray arr;
    jbyte     *p;
    jboolean   isCopy;
    jsize      len;
} PinnedArray;

/*
 * Pins arr via GetByteArrayElements.
 * Returns 1 on success, 0 on failure (exception already thrown).
 */
int pinArray(JNIEnv *env, PinnedArray *pa, jbyteArray arr, const char *errorMsg);

/*
 * Releases a pinned array. If the JVM gave us a copy and cleanse is set,
 * the copy is zeroed before being freed (after writing it back when commit
 * is set). Safe to call with an exception pending or with an unpinned array.
 */
void unpinArray(JNIEnv *env, PinnedArray *pa, int commit, int cleanse);

/*
 * Internal cipher context - opaque handle exchanged as jlong with Java.
 * Shared across SymmetricCipher, CCM, and GCM implementations.
 */
typedef struct {
    EVP_CIPHER_CTX *ctx;        /* OpenSSL cipher context */
    EVP_CIPHER     *cipher;     /* Fetched cipher (EVP_CIPHER_fetch) */
    int             blockSize;  /* Cipher block size in bytes */
    unsigned char  *iv;         /* IV given to CIPHER_init (for needsReinit) */
    int             ivLen;      /* IV length in bytes */
    int             tagLen;      /* Authentication tag length */
    int             updateCount; /* Number of update calls */
} CipherContext;

//============================================================================
// Validation helpers
//============================================================================

int checkRange(JNIEnv *env, jbyteArray arr, jint off, jlong required, const char *msg);
int checkAad(JNIEnv *env, jbyteArray aad, jint aadLen, const char *msg);

//============================================================================
// Memory helpers
//============================================================================

void *mallocSafe(JNIEnv *env, size_t size, const char *errorMsg);

/*
 * DER OctetString helpers (0x04 0x82 HH LL <raw>).
 * Used for private key serialisation to match the format expected by the Java layer.
 */
unsigned char *encode_octet_string(const unsigned char *raw, size_t rawLen, size_t *outLen);
unsigned char *decode_octet_string(const unsigned char *enc, size_t encLen, size_t *rawLen);

/*
 * DER BitString helpers (0x03 0x82 HH LL 0x00 <raw>).
 * Used for public key serialisation to match the format expected by the Java layer.
 */
unsigned char *encode_bit_string(const unsigned char *raw, size_t rawLen, size_t *outLen);
unsigned char *decode_bit_string(const unsigned char *enc, size_t encLen, size_t *rawLen);

#endif

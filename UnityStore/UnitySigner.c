#include "UnitySigner.h"
#include <openssl/cms.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <string.h>

// Decode the CMS envelope. This reads metadata only; iOS decides whether to trust the profile.
int USContent(const uint8_t *bytes, int size, uint8_t *out, int capacity) {
    CMS_ContentInfo *cms = d2i_CMS_ContentInfo(NULL, &bytes, size);
    if (!cms) return 0;
    ASN1_OCTET_STRING **body = CMS_get0_content(cms);
    int n = body && *body ? ASN1_STRING_length(*body) : 0;
    if (n > 0 && n <= capacity) memcpy(out, ASN1_STRING_get0_data(*body), n);
    else n = 0;
    CMS_ContentInfo_free(cms);
    return n;
}

static CRYPTO_ONCE once = CRYPTO_ONCE_STATIC_INIT;
static void loadProviders(void) {
    OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER_load(NULL, "legacy");
}

static EVP_PKEY *matchingKey(const STACK_OF(PKCS12_SAFEBAG) *bags, const char *pass,
                              X509 *leaf, int *status, unsigned depth) {
    if (depth > 8) { *status = -6; return NULL; }
    for (int i = 0; i < sk_PKCS12_SAFEBAG_num(bags); i++) {
        const PKCS12_SAFEBAG *bag = sk_PKCS12_SAFEBAG_value(bags, i);
        int type = PKCS12_SAFEBAG_get_nid(bag);
        if (type == NID_safeContentsBag) {
            EVP_PKEY *nested = matchingKey(PKCS12_SAFEBAG_get0_safes(bag), pass, leaf, status, depth+1);
            if (nested) return nested;
            continue;
        }
        PKCS8_PRIV_KEY_INFO *decoded = NULL;
        const PKCS8_PRIV_KEY_INFO *info = NULL;
        if (type == NID_keyBag) info = PKCS12_SAFEBAG_get0_p8inf(bag);
        else if (type == NID_pkcs8ShroudedKeyBag)
            info = decoded = PKCS12_decrypt_skey(bag, pass, pass ? -1 : 0);
        else continue;
        EVP_PKEY *key = info ? EVP_PKCS82PKEY(info) : NULL;
        PKCS8_PRIV_KEY_INFO_free(decoded);
        if (!key) { *status = -6; continue; }
        if (X509_check_private_key(leaf, key) == 1) return key;
        EVP_PKEY_free(key);
        if (*status != -6) *status = -4;
    }
    return NULL;
}

// Match the profile certificate against every available private key, then give
// Zsign a single encrypted identity. No unencrypted private key is written to disk.
int USPrepare(const uint8_t *bytes, int size, const char *password,
              const uint8_t *certificate, int certSize, const char *temporary,
              uint8_t *out, int capacity) {
    CRYPTO_THREAD_run_once(&once, loadProviders);
    ERR_clear_error();
    PKCS12 *p12 = d2i_PKCS12(NULL, &bytes, size);
    if (!p12) return -1;
    const char *pass = password;
    int status = -3;
    if (PKCS12_mac_present(p12) && !PKCS12_verify_mac(p12, pass, -1)) {
        if (!*pass && PKCS12_verify_mac(p12, NULL, 0)) pass = NULL;
        else { int code = ERR_peek_error() ? -6 : -2; PKCS12_free(p12); return code; }
    }
    X509 *leaf = d2i_X509(NULL, &certificate, certSize);
    STACK_OF(PKCS7) *safes = PKCS12_unpack_authsafes(p12);
    PKCS12_free(p12);
    EVP_PKEY *key = NULL;
    if (!safes || !leaf) status = -6;
    for (int i = 0; leaf && !key && i < sk_PKCS7_num(safes); i++) {
        PKCS7 *safe = sk_PKCS7_value(safes, i);
        STACK_OF(PKCS12_SAFEBAG) *bags = NULL;
        if (PKCS7_type_is_data(safe)) bags = PKCS12_unpack_p7data(safe);
        else if (PKCS7_type_is_encrypted(safe))
            bags = PKCS12_unpack_p7encdata(safe, pass, pass ? -1 : 0);
        if (!bags) { status = -6; continue; }
        key = matchingKey(bags, pass, leaf, &status, 0);
        sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
    }
    sk_PKCS7_pop_free(safes, PKCS7_free);
    if (key) {
        int start = X509_cmp_current_time(X509_get0_notBefore(leaf));
        int end = X509_cmp_current_time(X509_get0_notAfter(leaf));
        if (start >= 0 || end <= 0) status = -5;
        else {
            ERR_clear_error();
            PKCS12 *single = PKCS12_create(temporary, "UnityStore", key, leaf, NULL, 0, 0, 0, 0, 0);
            int n = single ? i2d_PKCS12(single, NULL) : 0;
            status = n > 0 && n <= capacity ? i2d_PKCS12(single, &out) : -6;
            PKCS12_free(single);
        }
    }
    EVP_PKEY_free(key);
    X509_free(leaf);
    ERR_clear_error();
    return status;
}

// OpenSSL 3+ adapter for Blood's rego.RsaSigner. All slices are borrowed
// for this call only. Never serialize the key or expose OpenSSL diagnostics.
#include <stdint.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>

#define INPUT(name) const uint8_t *name, size_t name##_len

// A positive result is the signature length, zero rejects an invalid key,
// and a negative result indicates a provider failure.
int32_t rego_openssl_sign(uint32_t hash, INPUT(n), INPUT(e), INPUT(d),
                          INPUT(p), INPUT(q), INPUT(dp), INPUT(dq), INPUT(qi),
                          INPUT(message), uint8_t *output, size_t capacity) {
    static const char *const names[] = {
        OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E, OSSL_PKEY_PARAM_RSA_D,
        OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2,
        OSSL_PKEY_PARAM_RSA_EXPONENT1, OSSL_PKEY_PARAM_RSA_EXPONENT2,
        OSSL_PKEY_PARAM_RSA_COEFFICIENT1
    };
    const uint8_t *parts[] = {n, e, d, p, q, dp, dq, qi};
    const size_t sizes[] = {n_len, e_len, d_len, p_len, q_len, dp_len, dq_len, qi_len};
    const EVP_MD *md = hash == 256 ? EVP_sha256() : hash == 384 ? EVP_sha384() :
                       hash == 512 ? EVP_sha512() : NULL;
    if (!md || n_len < 256 || n_len > 512 || capacity < n_len || e_len > 4)
        return 0;
    for (size_t i = 0; i < 8; ++i) {
        if (!sizes[i] || sizes[i] > n_len || !parts[i][0])
            return 0;
    }

    int32_t result = -1;
    int marked = ERR_set_mark();
    BIGNUM *numbers[8] = {0};
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *import = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    EVP_PKEY_CTX *check = NULL, *sign = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!builder || !import || !ctx)
        goto done;
    for (size_t i = 0; i < 8; ++i) {
        numbers[i] = BN_secure_new();
        if (!numbers[i] || !BN_bin2bn(parts[i], (int)sizes[i], numbers[i]) ||
            !OSSL_PARAM_BLD_push_BN(builder, names[i], numbers[i]))
            goto done;
    }
    params = OSSL_PARAM_BLD_to_param(builder);
    if (!params || EVP_PKEY_fromdata_init(import) <= 0)
        goto done;
    if (EVP_PKEY_fromdata(import, &key, EVP_PKEY_KEYPAIR, params) <= 0 ||
        EVP_PKEY_get_bits(key) < 2048) {
        result = 0;
        goto done;
    }
    check = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (!check)
        goto done;
    // Check all supplied components, including the CRT parameters, before use.
    int valid = EVP_PKEY_pairwise_check(check);
    if (valid != 1) {
        result = valid == 0 ? 0 : -1;
        goto done;
    }
    size_t len = capacity;
    if (EVP_DigestSignInit(ctx, &sign, md, NULL, key) == 1 &&
        EVP_PKEY_CTX_set_rsa_padding(sign, RSA_PKCS1_PADDING) > 0 &&
        EVP_DigestSign(ctx, output, &len, message, message_len) == 1 && len == n_len)
        result = (int32_t)len;

done:
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_CTX_free(check);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(import);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    for (size_t i = 0; i < 8; ++i)
        BN_clear_free(numbers[i]);
    if (marked)
        ERR_pop_to_mark();
    else
        ERR_clear_error();
    return result;
}

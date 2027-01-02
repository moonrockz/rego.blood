// OpenSSL 3+ adapter for Blood's rego.RsaSigner (RS*, PS*, ES*). All slices are
// borrowed for this call only. Never serialize keys or expose OpenSSL diagnostics.
#include <stdint.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>

#define INPUT(name) const uint8_t *name, size_t name##_len

// A positive result is the signature length, zero rejects an invalid key,
// and a negative result indicates a provider failure.
static int32_t rsa_sign_impl(uint32_t hash, int pss, INPUT(n), INPUT(e), INPUT(d),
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
    if (EVP_DigestSignInit(ctx, &sign, md, NULL, key) == 1) {
        int pad_ok = pss
            ? (EVP_PKEY_CTX_set_rsa_padding(sign, RSA_PKCS1_PSS_PADDING) > 0 &&
               EVP_PKEY_CTX_set_rsa_pss_saltlen(sign, RSA_PSS_SALTLEN_DIGEST) > 0 &&
               EVP_PKEY_CTX_set_rsa_mgf1_md(sign, md) > 0)
            : (EVP_PKEY_CTX_set_rsa_padding(sign, RSA_PKCS1_PADDING) > 0);
        if (pad_ok && EVP_DigestSign(ctx, output, &len, message, message_len) == 1 && len == n_len)
            result = (int32_t)len;
    }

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

int32_t rego_openssl_sign(uint32_t hash, INPUT(n), INPUT(e), INPUT(d),
                          INPUT(p), INPUT(q), INPUT(dp), INPUT(dq), INPUT(qi),
                          INPUT(message), uint8_t *output, size_t capacity) {
    return rsa_sign_impl(hash, 0, n, n_len, e, e_len, d, d_len, p, p_len,
                         q, q_len, dp, dp_len, dq, dq_len, qi, qi_len,
                         message, message_len, output, capacity);
}

int32_t rego_openssl_pss_sign(uint32_t hash, INPUT(n), INPUT(e), INPUT(d),
                              INPUT(p), INPUT(q), INPUT(dp), INPUT(dq), INPUT(qi),
                              INPUT(message), uint8_t *output, size_t capacity) {
    return rsa_sign_impl(hash, 1, n, n_len, e, e_len, d, d_len, p, p_len,
                         q, q_len, dp, dp_len, dq, dq_len, qi, qi_len,
                         message, message_len, output, capacity);
}

int32_t rego_openssl_ec_sign(uint32_t curve_bits, INPUT(d), INPUT(x), INPUT(y),
                             INPUT(message), uint8_t *output, size_t capacity) {
    const char *group = NULL;
    const EVP_MD *md = NULL;
    size_t width = 0;
    if (curve_bits == 256) {
        group = "prime256v1";
        md = EVP_sha256();
        width = 32;
    } else if (curve_bits == 384) {
        group = "secp384r1";
        md = EVP_sha384();
        width = 48;
    } else if (curve_bits == 521) {
        group = "secp521r1";
        md = EVP_sha512();
        width = 66;
    } else {
        return 0;
    }
    if (d_len != width || x_len != width || y_len != width || capacity < 2 * width)
        return 0;

    uint8_t pub[1 + 2 * 66];
    pub[0] = 0x04;
    memcpy(pub + 1, x, width);
    memcpy(pub + 1 + width, y, width);

    int32_t result = -1;
    int marked = ERR_set_mark();
    BIGNUM *priv_bn = BN_secure_new();
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *import = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_CTX *check = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    ECDSA_SIG *sig = NULL;
    if (!priv_bn || !builder || !import || !ctx)
        goto done;
    if (!BN_bin2bn(d, (int)d_len, priv_bn) ||
        !OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME, group, 0) ||
        !OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY, pub, 1 + 2 * width) ||
        !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_PRIV_KEY, priv_bn))
        goto done;
    params = OSSL_PARAM_BLD_to_param(builder);
    if (!params || EVP_PKEY_fromdata_init(import) <= 0)
        goto done;
    if (EVP_PKEY_fromdata(import, &key, EVP_PKEY_KEYPAIR, params) <= 0) {
        result = 0;
        goto done;
    }
    check = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (!check)
        goto done;
    int valid = EVP_PKEY_pairwise_check(check);
    if (valid != 1) {
        result = valid == 0 ? 0 : -1;
        goto done;
    }
    uint8_t der[160];
    size_t der_len = sizeof(der);
    if (EVP_DigestSignInit(ctx, NULL, md, NULL, key) == 1 &&
        EVP_DigestSign(ctx, der, &der_len, message, message_len) == 1 &&
        der_len > 0 && der_len <= sizeof(der)) {
        const unsigned char *ptr = der;
        sig = d2i_ECDSA_SIG(NULL, &ptr, (long)der_len);
        if (sig && ptr == der + der_len) {
            const BIGNUM *r = NULL, *s = NULL;
            ECDSA_SIG_get0(sig, &r, &s);
            if (r && s &&
                BN_bn2binpad(r, output, (int)width) == (int)width &&
                BN_bn2binpad(s, output + width, (int)width) == (int)width) {
                result = (int32_t)(2 * width);
            }
        }
    }

done:
    ECDSA_SIG_free(sig);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_CTX_free(check);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(import);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    BN_clear_free(priv_bn);
    if (marked)
        ERR_pop_to_mark();
    else
        ERR_clear_error();
    return result;
}

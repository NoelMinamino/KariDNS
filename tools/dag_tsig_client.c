#include "dag_tsig_client.h"
#include "dns_dnssec_key.h"

void parse_tsig_str(char *tsig_str, query_opts_t *qo) {
    qo->want_tsig = true;
    char *colon1 = strchr(tsig_str, ':');
    if (colon1) {
        char *colon2 = strchr(colon1 + 1, ':');
        char *alg, *name, *secret_b64;
        if (colon2) {
            *colon1 = '\0'; *colon2 = '\0';
            alg = strdup(tsig_str); name = strdup(colon1 + 1); secret_b64 = colon2 + 1;
        } else {
            *colon1 = '\0';
            alg = strdup("hmac-sha256"); name = strdup(tsig_str); secret_b64 = colon1 + 1;
        }
        if (qo->tsig_key.algorithm) free((void *)qo->tsig_key.algorithm);
        if (qo->tsig_key.name) free((void *)qo->tsig_key.name);
        qo->tsig_key.algorithm = alg;
        qo->tsig_key.name = name;
        int b64_len = strlen(secret_b64);
        int pad = 0;
        if (b64_len > 0 && secret_b64[b64_len - 1] == '=') pad++;
        if (b64_len > 1 && secret_b64[b64_len - 2] == '=') pad++;
        size_t decoded_upper_bound = ((b64_len + 3) / 4) * 3;
        if (b64_len == 0 || decoded_upper_bound > sizeof(qo->tsig_key.secret_decoded)) {
            fprintf(stderr, "warning: tsig secret base64 too long or empty\n");
            qo->want_tsig = false;
            return;
        }
        int dec_len = EVP_DecodeBlock(qo->tsig_key.secret_decoded, (const unsigned char *)secret_b64, b64_len);
        if (dec_len > 0 && dec_len >= pad) {
            qo->tsig_key.secret_decoded_len = (size_t)(dec_len - pad);
        } else {
            fprintf(stderr, "warning: invalid tsig secret base64\n");
            qo->want_tsig = false;
        }
    } else {
        fprintf(stderr, "warning: invalid tsig format (expected [alg:]name:key)\n");
        qo->want_tsig = false;
    }
}

void parse_tsig_keyfile(const char *path, query_opts_t *qo) {
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "warning: could not open TSIG key file '%s': %s\n", path, strerror(errno));
        return;
    }
    
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);

    #define KARIDNS_MAX_TSIG_KEYFILE_SIZE (64 * 1024)
    if (size < 0 || size > KARIDNS_MAX_TSIG_KEYFILE_SIZE) {
        fprintf(stderr, "warning: TSIG key file '%s' is not a regular seekable file or exceeds size limit\n", path);
        fclose(f);
        return;
    }
    
    char *buf = malloc((size_t)size + 1);
    if (!buf) { fclose(f); return; }
    size_t n = fread(buf, 1, (size_t)size, f);
    buf[n] = '\0';
    fclose(f);
    
    char name[128] = {0}, algo[128] = {0}, secret[256] = {0};
    
    char *p = strstr(buf, "key ");
    if (p) {
        p += 4;
        while (*p == ' ' || *p == '\t' || *p == '\n') p++;
        if (*p == '"') {
            p++;
            char *end = strchr(p, '"');
            if (end && (long)(end - p) < (long)sizeof(name)) {
                memcpy(name, p, end - p);
                name[end - p] = '\0';
            }
        } else {
            sscanf(p, "%127s", name);
        }
    }
    
    p = strstr(buf, "algorithm ");
    if (p) {
        p += 10;
        while (*p == ' ' || *p == '\t' || *p == '\n') p++;
        if (*p == '"') p++;
        char *end = p;
        while (*end && *end != ';' && *end != '"' && *end != ' ' && *end != '\n') end++;
        if ((long)(end - p) < (long)sizeof(algo)) {
            memcpy(algo, p, end - p);
            algo[end - p] = '\0';
        }
    }
    
    p = strstr(buf, "secret ");
    if (p) {
        p += 7;
        while (*p == ' ' || *p == '\t' || *p == '\n') p++;
        if (*p == '"') {
            p++;
            char *end = strchr(p, '"');
            if (end && (long)(end - p) < (long)sizeof(secret)) {
                memcpy(secret, p, end - p);
                secret[end - p] = '\0';
            }
        } else {
            char *end = p;
            while (*end && *end != ';' && *end != ' ' && *end != '\t' && *end != '\n') end++;
            if ((long)(end - p) < (long)sizeof(secret)) {
                memcpy(secret, p, end - p);
                secret[end - p] = '\0';
            }
        }
    }
    
    free(buf);
    
    if (name[0] && secret[0]) {
        if (!algo[0]) {
            if (strlcpy(algo, "hmac-sha256", sizeof(algo)) >= sizeof(algo)) {
                fprintf(stderr, "warning: algorithm name truncated\n");
            }
        }
        size_t combined_len = strlen(name) + strlen(secret) + strlen(algo) + 3;
        char *combined_copy = arena_alloc(&g_dag_arena, combined_len);
        if (!combined_copy) {
            fprintf(stderr, "error: out of memory for TSIG key string\n");
            return;
        }
        snprintf(combined_copy, combined_len, "%s:%s:%s", algo, name, secret);
        parse_tsig_str(combined_copy, qo);
    } else {
        fprintf(stderr, "warning: failed to parse TSIG key from '%s'\n", path);
    }
}

static void extract_bind_key_info_from_filename(const char *path, char *out_name, size_t name_size, uint8_t *out_alg, uint16_t *out_tag) {
    if (!path) return;
    const char *slash = strrchr(path, '/');
#ifdef _WIN32
    const char *bslash = strrchr(path, '\\');
    if (bslash && (!slash || bslash > slash)) slash = bslash;
#endif
    const char *base = slash ? slash + 1 : path;
    if (base[0] != 'K') return;

    const char *p = base + 1;
    const char *plus1 = strchr(p, '+');
    if (!plus1) return;

    size_t nlen = (size_t)(plus1 - p);
    if (nlen > 0 && nlen < name_size && out_name && out_name[0] == '\0') {
        memcpy(out_name, p, nlen);
        out_name[nlen] = '\0';
        if (dns_name_len_no_root(out_name, nlen) == nlen && nlen + 1 < name_size) {   /* ("a\." has no final dot) */
            out_name[nlen] = '.';
            out_name[nlen + 1] = '\0';
        }
    }

    const char *plus2 = strchr(plus1 + 1, '+');
    if (!plus2) return;

    if (out_alg && *out_alg == 0) {
        *out_alg = (uint8_t)atoi(plus1 + 1);
    }

    if (out_tag && *out_tag == 0) {
        *out_tag = (uint16_t)atoi(plus2 + 1);
    }
}

bool load_bind_sig0_private_key(const char *path, sig0_key_t *key) {
    if (!path || !key) return false;
    FILE *f = fopen(path, "r");
    if (!f) return false;

    char file_buf[8192];
    size_t nread = fread(file_buf, 1, sizeof(file_buf) - 1, f);
    fclose(f);
    if (nread == 0) return false;
    file_buf[nread] = '\0';

    if (strstr(file_buf, "Private-key-format:") == NULL) {
        return false;
    }

    char name_from_fn[256] = {0};
    uint8_t alg_from_fn = 0;
    uint16_t tag_from_fn = 0;
    extract_bind_key_info_from_filename(path, name_from_fn, sizeof(name_from_fn), &alg_from_fn, &tag_from_fn);

    if (name_from_fn[0] == '\0' && !key->signer_name) {
        char key_path[1024];
        size_t plen = strlen(path);
        if (plen > 8 && strcmp(path + plen - 8, ".private") == 0 && plen < sizeof(key_path)) {
            memcpy(key_path, path, plen - 8);
            memcpy(key_path + plen - 8, ".key", 5);
            FILE *kf = fopen(key_path, "r");
            if (kf) {
                char kline[512];
                while (fgets(kline, sizeof(kline), kf)) {
                    char *lp = kline;
                    while (*lp == ' ' || *lp == '\t') lp++;
                    if (*lp == ';' || *lp == '#' || *lp == '\0' || *lp == '\r' || *lp == '\n') continue;
                    char *space = strpbrk(lp, " \t\r\n");
                    if (space) {
                        *space = '\0';
                        size_t dlen = strlen(lp);
                        if (dlen > 0 && dlen < sizeof(name_from_fn)) {
                            memcpy(name_from_fn, lp, dlen);
                            name_from_fn[dlen] = '\0';
                            if (dns_name_len_no_root(name_from_fn, dlen) == dlen && dlen + 1 < sizeof(name_from_fn)) {
                                name_from_fn[dlen] = '.';
                                name_from_fn[dlen + 1] = '\0';
                            }
                        }
                        break;
                    }
                }
                fclose(kf);
            }
        }
    }

    /* The key: the reading is in dns_dnssec_key.c (algorithms 8, 10, 13, 14, 15, 16, 18; the preset key->algorithm, else the
     * Algorithm: line, else the one of the file name).  SIG(0) uses the legacy-key reading (DNSSEC_KEY_SIG0_COMPAT: no RSA CRT consistency check, no ECDSA scalar range check,
     * a missing RSA CRT field is fine; the v1.2 / v1.3 format, strict base64 and RSA of 512 bits or more are enforced) and the
     * algorithms it always signed with. */
    dns_dnssec_key_opts_t kopts = { DNSSEC_KEY_SIG0_COMPAT, key->algorithm, alg_from_fn };
    dns_dnssec_key_t parsed;
    char kerr[DNSSEC_KEY_ERR_LEN];
    int prc = dns_dnssec_key_parse(file_buf, nread, &kopts, &parsed, kerr, sizeof(kerr));
    OPENSSL_cleanse(file_buf, sizeof(file_buf));
    if (prc != 0) {
        fprintf(stderr, "error: %s\n", kerr);
        fprintf(stderr, "error: failed to reconstruct private key from BIND file '%s'\n", path);
        return false;
    }
    if (!sig0_algorithm_supported(parsed.algorithm)) {
        fprintf(stderr, "error: unsupported BIND DNSSEC algorithm %d for SIG(0)\n", parsed.algorithm);
        dns_dnssec_key_free(&parsed);
        return false;
    }
    EVP_PKEY *pkey = parsed.pkey;
    const uint8_t alg = parsed.algorithm;

    if (key->pkey) {
        EVP_PKEY_free(key->pkey);
        key->pkey = NULL;
    }
    key->pkey = pkey;
    key->algorithm = alg;
    if (key->key_tag == 0 && tag_from_fn > 0) {
        key->key_tag = tag_from_fn;
    }
    if (!key->signer_name && name_from_fn[0] != '\0') {
        key->signer_name = strdup(name_from_fn);
    }

    return true;
}

bool load_sig0_pkey(const char *path, sig0_key_t *key) {
    if (!path || !key) return false;
    if (load_bind_sig0_private_key(path, key)) {
        return true;
    }
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "error: could not open SIG(0) private key file '%s': %s\n", path, strerror(errno));
        return false;
    }
    EVP_PKEY *pkey = PEM_read_PrivateKey(f, NULL, NULL, NULL);
    fclose(f);
    if (!pkey) {
        fprintf(stderr, "error: failed to parse PEM private key from '%s'\n", path);
        return false;
    }

    if (key->algorithm == 0) {
        int base_id = EVP_PKEY_base_id(pkey);
        if (base_id == EVP_PKEY_RSA) {
            key->algorithm = 8; // RSASHA256
        } else if (base_id == EVP_PKEY_EC) {
            char curve_name[64] = {0};
            size_t cn_len = 0;
            if (EVP_PKEY_get_utf8_string_param(pkey, "group", curve_name, sizeof(curve_name), &cn_len) == 1) {
                if (strcmp(curve_name, "P-256") == 0 || strcmp(curve_name, "prime256v1") == 0) {
                    key->algorithm = 13; // ECDSAP256SHA256
                } else if (strcmp(curve_name, "P-384") == 0 || strcmp(curve_name, "secp384r1") == 0) {
                    key->algorithm = 14; // ECDSAP384SHA384
                } else {
                    key->algorithm = 13; // Default EC to P-256
                }
            } else {
                key->algorithm = 13; // Default EC to P-256
            }
        } else if (base_id == EVP_PKEY_ED25519) {
            key->algorithm = 15; // ED25519
        } else if (EVP_PKEY_is_a(pkey, "ML-DSA-44")) {
            key->algorithm = DNSSEC_ALG_MLDSA44; // MLDSA44 (OpenSSL 3.5+)
        } else {
            fprintf(stderr, "error: unsupported private key type (base_id %d) for SIG(0)\n", base_id);
            EVP_PKEY_free(pkey);
            return false;
        }
    }

    if (key->pkey) {
        EVP_PKEY_free(key->pkey);
        key->pkey = NULL;
    }
    key->pkey = pkey;
    return true;
}

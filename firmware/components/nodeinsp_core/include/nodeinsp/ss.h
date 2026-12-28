/* Shadowsocks AEAD request framing (stage 6, p6_ss).
 *
 * Pure C, allocation-free: the device layer owns the TCP/TLS stream, this
 * module turns a Shadowsocks node config into exactly the bytes a server
 * expects for one TCP CONNECT, and opens the chunks it sends back. The byte
 * layout is therefore verifiable on a host without a server.
 *
 * What is supported, and why only this:
 *
 *   2022-blake3-aes-128-gcm   the modern AEAD-2022 stream: explicit IV, the
 *                             fixed request header (IV | session_id | type |
 *                             timestamp | length | payload) and, in both
 *                             directions, a separate per-direction subkey so a
 *                             replayed/duplicated direction is rejected.
 *   2022-blake3-aes-256-gcm   same layout, 32-byte PSK.
 *   aes-256-gcm / aes-128-gcm classic AEAD, TCP only.
 *
 * Out of scope (reported as UNSUPPORTED by the node parser, never INVALID):
 * chacha20-ietf-poly1305 and xchacha20 (no ChaCha20-Poly1305 in a trimmed IDF
 * build), all stream ciphers (rc4-md5, aes-*-cfb, ...) which have no
 * authentication at all, and UDP. Multi-user (iPSK) 2022 layouts carry a second
 * key per user and are not distinguishable from a single-user node without the
 * server's user list, so they are treated as single-user.
 *
 * Wire format (2022-blake3-*, client -> server), after the transport is up
 * (TLS when the link carries tls, otherwise plain TCP):
 *
 *   salt(16 for aes-128, 32 for aes-256)  = random, sent in clear
 *   key = HKDF-SHA1(PSK, salt, "ss-subkey", key_len)
 *   header_chunk                          = AEAD(chunk + padding)
 *   chunks                                = AEAD(len(2) | payload) ...
 *
 * The header plaintext (the "fixed-length header") is:
 *
 *   session_id(key_len)   random per connection
 *   type(1)               = 0 (TCP)
 *   timestamp(8)          unix seconds, big endian (replay window ±30 s)
 *   payload_len(2)        length of the first payload chunk
 *   <request address + padding, when present>
 *
 * The server answers with its own salt + chunks in the same layout, and the
 * first decrypted bytes are the tunnelled payload (an HTTP response for us).
 *
 * Classic AEAD (aes-*-gcm) shares salt/HKDF/chunk framing but has no fixed
 * header: the first payload chunk is the address + data, as Shadowsocks AEAD
 * v1 defines it. The module builds both, so one code path sends the request.
 *
 * Verification stance: everything below is checked against the reference
 * layout (shadowsocks-rust / sing-box `Shadowsocks` stream), but the byte
 * layout is not something a public test vector pins for the 2022 header, so the
 * device treats a clean connection close during the exchange the same way it
 * treats Trojan's: "server rejected us", i.e. AUTH_FAILED.
 */
#ifndef NODEINSP_SS_H
#define NODEINSP_SS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Never longer than 32 bytes of PSK or subkey material. */
#define NI_SS_KEY_MAX 32u
#define NI_SS_KEY_MIN 16u
/* Largest salt is the aes-256 one. */
#define NI_SS_SALT_MAX 32u
#define NI_SS_TAG_LEN 16u
/* 2022 fixed header: session_id(key_len) + type(1) + ts(8) + len(2) + padding. */
#define NI_SS_FIXED_MAX (NI_SS_KEY_MAX + 1u + 8u + 2u + 16u)
/* Largest plaintext a chunk may carry (2-byte length field, minus padding). */
#define NI_SS_CHUNK_MAX 0x3FFFu
/* Raw bytes for one full chunk at the largest size:
 * len(2) + len_tag(16) + body(CHUNK_MAX) + body_tag(16). */
#define NI_SS_CHUNK_RAW_MAX (2u + 2u * NI_SS_TAG_LEN + NI_SS_CHUNK_MAX)
/* Address block bound: ATYP + 1+255 domain + port, as VLESS encodes it. */
#define NI_SS_ADDR_MAX (1u + 255u + 2u)

typedef enum {
    NI_SS_METHOD_UNKNOWN = 0,
    /* 2022 stream, single-user */
    NI_SS_METHOD_2022_BLAKE3_AES_128_GCM,
    NI_SS_METHOD_2022_BLAKE3_AES_256_GCM,
    /* classic AEAD (aes-*-gcm without the 2022 prefix) */
    NI_SS_METHOD_AES_128_GCM,
    NI_SS_METHOD_AES_256_GCM,
} ni_ss_method_t;

/* Map a method name ("2022-blake3-aes-128-gcm", "aes-256-gcm", ...) onto the
 * enum. Case-insensitive. UNKNOWN for anything the device cannot speak,
 * including every cipher outside the list above. */
ni_ss_method_t ni_ss_method_from_name(const char *name, size_t len);

/* True for the 2022 layouts (fixed header, session id, timestamp). */
bool ni_ss_method_is_2022(ni_ss_method_t m);

/* True when the method can be checked on this device at all. */
bool ni_ss_method_supported(ni_ss_method_t m);

/* Key length the method needs from the PSK (16 or 32 for every supported one);
 * 0 for UNKNOWN. Also the AEAD key length, which is what AES-128/256-GCM uses. */
size_t ni_ss_method_key_len(ni_ss_method_t m);

/* Name of the method as written in a URI (stable, log-safe). */
const char *ni_ss_method_name(ni_ss_method_t m);

/*
 * Turn the credential text of a `ss://` URI into the master key `key` that
 * every salt is HKDF-derived from.
 *
 * 2022 nodes carry the *base64* of the PSK in the userinfo, and that PSK IS
 * the master key. Classic AEAD nodes carry a password as text; the master key
 * is then EVP_BytesToKey(MD5, password, no salt) truncated to the method's key
 * length — the key the server itself derives, not the password bytes.
 * `method` decides which rule applies; the same function serves parsing
 * (validate) and checking (build the request), so the two can never disagree.
 *
 * Returns false when the base64 is malformed, a 2022 PSK's decoded length is
 * not the method's key length, or the password is empty. Nothing partial is
 * written on failure.
 */
bool ni_ss_key_from_credential(ni_ss_method_t method, const char *credential,
                               size_t cred_len, uint8_t out[NI_SS_KEY_MAX],
                               size_t *out_len);

/* HKDF-SHA1 as AEAD uses it: HKDF with salt = salt, IKM = master key,
 * info = "ss-subkey". Writes `out_len` bytes. This is the message-level KDF,
 * not the password-level one (see ni_ss_key_from_credential for that). */
bool ni_ss_subkey(const uint8_t *key, size_t key_len, const uint8_t *salt,
                  size_t salt_len, uint8_t *out, size_t out_len);

/* Incremental HKDF-SHA1 state, for the direction whose salt and key are known
 * up front and whose subkey is then reused for every chunk. */
typedef struct {
    uint8_t subkey[NI_SS_KEY_MAX];
    size_t key_len;
    uint8_t nonce[12];
    uint64_t counter;
} ni_ss_dir_t;

/* Prepare one direction: derive the subkey from (psk, salt) and zero the
 * chunk counter. Returns false on a bad method or length mismatch. */
bool ni_ss_dir_init(ni_ss_dir_t *d, ni_ss_method_t method, const uint8_t *psk,
                    size_t psk_len, const uint8_t *salt, size_t salt_len);

/*
 * One request, ready to send: the client salt (clear) followed by the AEAD
 * frames that carry the address block and the first payload.
 *
 * The layout is fixed so the caller can write it in one go:
 *   salt
 *   chunk(address + payload)        [2022: this is the fixed header + payload]
 * The chunk counter continues from zero for anything sent afterwards.
 */
typedef struct {
    ni_ss_method_t method;
    size_t key_len;
    size_t salt_len;
    ni_ss_dir_t up;   /* client -> server */
    uint8_t first_iv[NI_SS_SALT_MAX]; /* random material for the header */
} ni_ss_conn_t;

/*
 * Build the opening of a Shadowsocks TCP session to `host`:`port`.
 *
 * Writes `salt | frame(address + payload)` into `out` and its length in
 * *out_len. `payload` may be NULL/0 (2022 only: the header then announces an
 * empty first payload; classic AEAD requires the payload to be non-empty
 * because its first chunk is the address itself).
 *
 * Randomness comes from the caller: `nonce` must be `key_len` bytes of
 * unpredictable data (the device layer passes esp_fill_random output). It
 * seeds both the client salt and, for 2022, the session id — the core never
 * invents entropy, so a host test can pin the whole frame byte for byte.
 *
 * `unix_time` is the 2022 header's replay timestamp (the server rejects a
 * clock more than ~30 s off). Classic AEAD ignores it.
 *
 * Returns false on an unsupported method, an empty/short PSK, an unusable
 * address, or when `cap` cannot hold the whole frame — in every case nothing
 * partial is left for the caller to send.
 */
bool ni_ss_build_open(const ni_ss_method_t method, const uint8_t *psk, size_t psk_len,
                      const char *host, uint16_t port, const uint8_t *payload,
                      size_t payload_len, const uint8_t *nonce, uint64_t unix_time,
                      uint8_t *out, size_t cap, size_t *out_len);

/*
 * Build one AEAD chunk (used for every byte after the opening frame). `d` is
 * the direction state whose counter advances; `out` must hold
 * payload_len + 2 + NI_SS_TAG_LEN bytes. Returns false when payload_len is 0
 * or over NI_SS_CHUNK_MAX, or `cap` is too small.
 */
bool ni_ss_seal(ni_ss_method_t method, ni_ss_dir_t *d, const uint8_t *payload,
                size_t payload_len, uint8_t *out, size_t cap, size_t *out_len);

/*
 * Open one chunk from the server stream: `in` points at the 2-byte length
 * ciphertext (raw, unauthenticated), `in_len` is how many bytes are available.
 * Returns
 *   > 0   plaintext length written to `out`
 *   0     not enough bytes yet (need more; NI_SS_TAG_LEN + 2 at minimum)
 *   -1    authentication failed / malformed: the peer is not our server
 *        (or the PSK is wrong)
 * The counter advances only when a chunk opens.
 */
int ni_ss_open(ni_ss_method_t method, ni_ss_dir_t *d, const uint8_t *in, size_t in_len,
               uint8_t *out, size_t cap);

/*
 * Server-side direction set-up: a Shadowsocks server sends its own salt before
 * its first chunk. Returns the number of salt bytes that direction needs, so
 * the caller knows how much to read before the first ni_ss_open(). For a
 * classic AEAD method the salt is still sent (it is the server's own salt, not
 * the client's) and the length is the same.
 */
size_t ni_ss_server_salt_len(ni_ss_method_t method);

#ifdef __cplusplus
}
#endif

#endif /* NODEINSP_SS_H */

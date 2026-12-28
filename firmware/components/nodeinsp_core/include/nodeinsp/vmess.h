/* VMess AEAD request framing (stage 5, p5_vmess).
 *
 * Pure C, allocation-free: the device layer owns the TCP/TLS stream, this
 * module produces exactly the bytes a VMess server expects for an AEAD
 * (alterId = 0) connection, and opens the chunks it sends back. The whole point
 * is that the byte layout is verifiable on a host without a server.
 *
 * Wire format (VMess AEAD, client -> server), as the reference client builds it
 * (v2ray-core: proxy/vmess/encoding/client.go, proxy/vmess/aead/authid.go):
 *
 *   auth_id(16)   = CFB_{authidkey, authidiv}( utc_seconds(8) | rand(4) | crc32(12) )
 *   conn_nonce(8) = rand(8)                     (sent in clear)
 *   length(2)     = CFB_{lengthkey, lengthiv}( plaintext_length(2) )
 *   header(N)     = CFB_{headerkey, headeriv}( plaintext request header )
 *   body          = AEAD chunks: len(2) | tag(16) | ciphertext
 *
 * The IVs are never transmitted: both sides derive them from the connection
 * nonce, so this module must derive them exactly like the server:
 *
 *   authidkey = KDF16(path "AES Auth ID Encryption", seed = uuid)
 *   authidiv  = KDF16(path "AES Auth ID IV",         seed = uuid)
 *   cmdkey    = KDF16(path "VMess Header AEAD Key",  seed = uuid)
 *   cmdkey_iv = KDF16(path "VMess Header AEAD IV",   seed = uuid)
 *
 *   lengthkey = KDF16(path "VMess Header AEAD Key_Length", seed = sha256(cmdkey), salt = nonce)
 *   lengthiv  = KDF16(path "VMess Header AEAD IV_Length",  seed = sha256(cmdkey), salt = nonce)
 *   headerkey = KDF16(path "VMess Header AEAD Key_Header", seed = sha256(cmdkey), salt = nonce)
 *   headeriv  = KDF16(path "VMess Header AEAD IV_Header",  seed = sha256(cmdkey), salt = nonce)
 *
 *   bodykey   = KDF16(path "VMess Body Key", seed = sha256(cmdkey_iv), salt = nonce)
 *               then AES-128-CFB over sha256(bodykey) with an all-zero IV
 *   bodyiv    = KDF16(path "VMess Body IV",  seed = sha256(cmdkey_iv), salt = nonce)
 *               then AES-128-CFB over sha256(bodyiv)  with an all-zero IV
 *
 * where KDF16(path, seed, salt) =
 *       HMAC-SHA256( HMAC-SHA256(salt, "VMess AEAD KDF"), path )[0..16)
 * and a zero-length salt means "no salt": the prefix string is used as the key.
 * The seeds are used raw — the reference implementation encodes a []byte seed
 * as the three-byte header `0x0b 0x00 0x10` followed by the 16 bytes, and the
 * server applies the same rule, so the encoding is part of the protocol.
 *
 * Plaintext request header (the standard, non-legacy layout):
 *
 *   version(1)=1  body_iv(16)  body_key(16)  response_v(1)=1  option(1)=0
 *   padding_len(1)  security(1)  reserved(1)=0  command(1)=1 (TCP)
 *   port(2)  atype(1)  address  padding(padlen)    (padlen rounds the total up
 *   to a multiple of 16)
 *
 * Response header (server -> client):
 *
 *   response_v(1)  option(1)  command(1)  command_len(1)  command body
 *
 * followed by the AEAD chunks of the tunnelled reply.
 *
 * What this device supports and what it does not:
 *
 *   supported   AEAD (alterId = 0), security "none" or "aes-128-gcm"
 *   refused     alterId > 0 (legacy, needs the whole MD5/KDF legacy stack),
 *               chacha20-poly1305 (no ChaCha20-Poly1305 in a trimmed IDF build)
 *
 * A refused combination is reported as UNSUPPORTED, never as INVALID: the PRD
 * forbids collapsing "we cannot check this" into "the node is dead".
 */
#ifndef NODEINSP_VMESS_H
#define NODEINSP_VMESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nodeinsp/node.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NI_VMESS_AUTH_ID_LEN 16u
#define NI_VMESS_NONCE_LEN 8u
#define NI_VMESS_TAG_LEN 16u
#define NI_VMESS_KEY_LEN 16u
#define NI_VMESS_IV_LEN 16u
#define NI_VMESS_UUID_LEN 16u

/* Header caps. The plaintext header is 1+16+16+1+1+1+1+1+1+2+1+255 = 297 in the
 * worst case, rounded up to a multiple of 16; 320 is a safe bound. The CFB
 * output is the same size and carries a 2-byte length in front of it. */
#define NI_VMESS_HDR_PLAIN_MAX 320u
#define NI_VMESS_HDR_MAX 352u
/* Whole opening frame (auth id + nonce + length + header). */
#define NI_VMESS_OPEN_MAX                                                        \
    (NI_VMESS_AUTH_ID_LEN + NI_VMESS_NONCE_LEN + 2u + NI_VMESS_HDR_MAX)

/* VMess security byte 0x03 = AES-128-GCM, 0x05 = none (plaintext over the
 * AEAD-framed channel). Only these two are ever produced; the parser maps them
 * in node.h (ni_node_t::vmess_cipher). */
#define NI_VMESS_SEC_NONE 0x05u
#define NI_VMESS_SEC_AES128GCM 0x03u

/* Command byte: 0x01 = TCP. UDP (0x02) is never sent by a check. */
#define NI_VMESS_CMD_TCP 0x01u

/* Largest plaintext one chunk can carry (the length field is 16 bits). */
#define NI_VMESS_CHUNK_MAX 0x3FFFu

/* Plaintext per chunk the device uses: small enough that a 1.1 KB stack buffer
 * holds one sealed frame, large enough that an HTTP probe is one chunk. */
#define NI_VMESS_CHUNK_PLAIN 1024u

/* ------------------------------------------------------------------------- */
/* primitives (exposed for tests)                                            */
/* ------------------------------------------------------------------------- */

/* RFC 5869 HKDF-SHA256. `out` gets `out_len` bytes (<= 32). Returns false only
 * on obviously invalid arguments. */
bool ni_vmess_hkdf_sha256(const uint8_t *key, size_t key_len, const uint8_t *salt,
                          size_t salt_len, const uint8_t *info, size_t info_len,
                          uint8_t *out, size_t out_len);

/* SHA-256, used to hash the derived keys before they seed the next KDF step.
 * Exposed so a host test can check the chain one link at a time. */
void ni_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* v2ray's KDF16: HMAC-SHA256(HMAC-SHA256(salt, "VMess AEAD KDF"), path)[0..16).
 *
 * A NULL or zero-length salt means "no salt", the form used by the keys derived
 * from the UUID. Exposed because a mismatch with the server here breaks every
 * frame; nothing else in this module is as worth pinning.
 */
bool ni_vmess_kdf16(const uint8_t *seed, size_t seed_len, const uint8_t *salt,
                    size_t salt_len, const uint8_t *path, size_t path_len,
                    uint8_t out[NI_VMESS_KEY_LEN]);

/* AES-128/192/256 single block, encrypt only (the protocol needs nothing else
 * for CFB). `key_len` must be 16, 24 or 32. */
bool ni_aes_block_encrypt(const uint8_t *key, size_t key_len, const uint8_t in[16],
                          uint8_t out[16]);

/* AES-CFB128 (full-block feedback, the variant VMess uses for the header).
 * Encrypt and decrypt are the same operation. In place is allowed. */
void ni_aes_cfb128(const uint8_t *key, size_t key_len, const uint8_t iv[16],
                   uint8_t *buf, size_t len, bool encrypt);

/* Two CFB128 runs with different keys, as the VMess AEAD header needs them:
 * `head` (the 2-byte plaintext length) is encrypted with the length key/IV and
 * `body` (the request header) with the header key/IV. Both are in place.
 *
 * This is exactly what v2ray-core does: it creates one CFB cipher, re-keys it
 * for the length write, then re-keys it again for the header write. Go's
 * cipher.Stream restarts its register on SetIV, so the two writes are separate
 * keystream runs — not one continuous run, which is the mistake that shows up
 * as a garbage length on the server.
 *
 * Argument order is (header key/IV, length key/IV, head, body): the two key
 * pairs first, in the same order the caller derives them, then the two buffers.
 * `head` is always the length field, so it always runs under the length key.
 *
 * `encrypt` selects the CFB direction and is NOT cosmetic: CFB feeds the register
 * from the ciphertext, which for a decrypt run is the input rather than the
 * output. Passing true on both sides of a round trip decrypts to garbage. */
bool ni_aes_cfb128_fields(const uint8_t *hdr_key, const uint8_t hdr_iv[16],
                          const uint8_t *len_key, const uint8_t len_iv[16],
                          uint8_t *head, size_t head_len, uint8_t *body, size_t body_len,
                          bool encrypt);

/* AES-GCM, 128-bit key (the only size VMess uses). Encrypt writes ciphertext
 * and tag; decrypt verifies the tag and refuses on mismatch. The nonce is 12
 * bytes, as VMess and Shadowsocks AEAD use. */
bool ni_aes_gcm_encrypt(const uint8_t key[16], const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                        uint8_t *out, uint8_t tag[16]);
bool ni_aes_gcm_decrypt(const uint8_t key[16], const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                        const uint8_t tag[16], uint8_t *out);

/* The same construction over an explicit key length: 16 (AES-128-GCM, what
 * the two above are) or 32 (AES-256-GCM, which Shadowsocks AEAD's
 * aes-256-gcm / 2022-blake3-aes-256-gcm methods need). One implementation, so a
 * tag bug cannot exist for one key size and not the other. */
bool ni_aes_gcm_encrypt_k(const uint8_t *key, size_t key_len, const uint8_t nonce[12],
                          const uint8_t *aad, size_t aad_len, const uint8_t *in,
                          size_t len, uint8_t *out, uint8_t tag[16]);
bool ni_aes_gcm_decrypt_k(const uint8_t *key, size_t key_len, const uint8_t nonce[12],
                          const uint8_t *aad, size_t aad_len, const uint8_t *in,
                          size_t len, const uint8_t tag[16], uint8_t *out);

/* GHASH's GF(2^128) multiply: x = x * y in the GCM bit order. Exposed so a host
 * test can pin it against the published vector: a wrong reduction constant or
 * shift direction breaks every tag and nothing else in the module. */
void ni_vmess_gf_mul(uint8_t *x, const uint8_t *y_block);

/* ------------------------------------------------------------------------- */
/* request builder                                                            */
/* ------------------------------------------------------------------------- */

/* What the header says to connect to. Filled by the caller from the parsed
 * node and the L3 target. */
typedef struct {
    const char *uuid; /* canonical 8-4-4-4-12 credential */
    const char *host; /* L3 target host (the request destination) */
    uint16_t port;    /* L3 target port, normally 80 */
    uint8_t security; /* NI_VMESS_SEC_* */
    uint32_t seq;     /* per-connection counter, mixes into the auth id */
} ni_vmess_req_t;

/* Per-connection keys. Filled by ni_vmess_build_request(); the caller keeps it
 * for the lifetime of the connection to seal and open chunks. */
typedef struct {
    uint8_t body_key[NI_VMESS_KEY_LEN];
    uint8_t body_iv[NI_VMESS_IV_LEN];
    uint8_t security; /* the security byte that went into the header */
} ni_vmess_conn_t;

/*
 * Build the opening frame: every byte the client sends *before* the first
 * tunnelled byte, including the request header (so the server connects the
 * destination). `cmd_time` plays the role of the UTC timestamp — the device
 * passes its clock, a host test a fixed value. `rand` must be 8 unpredictable
 * bytes (esp_random() on the device, fixed bytes in a test, which is what keeps
 * the frame deterministic).
 *
 * Writes the frame into `out`, its length into *out_len and the connection keys
 * into `conn`. Returns false when the request is not representable (bad UUID,
 * empty host, unsupported security byte, buffer too small).
 */
bool ni_vmess_build_request(const ni_vmess_req_t *req, int64_t cmd_time,
                            const uint8_t rand[NI_VMESS_NONCE_LEN], uint8_t *out,
                            size_t cap, size_t *out_len, ni_vmess_conn_t *conn);

/* Encrypted length + request header only. Exposed so a test can drive the
 * derivation step by step; the two leading bytes are the CFB-encrypted
 * plaintext length. */
bool ni_vmess_build_header(const ni_vmess_req_t *req,
                           const uint8_t cmd_key[NI_VMESS_KEY_LEN],
                           const uint8_t cmd_iv[NI_VMESS_IV_LEN],
                           const uint8_t nonce[NI_VMESS_NONCE_LEN], uint8_t *out, size_t cap,
                           size_t *out_len, uint8_t body_key[NI_VMESS_KEY_LEN],
                           uint8_t body_iv[NI_VMESS_IV_LEN]);

/* ------------------------------------------------------------------------- */
/* payload framing                                                            */
/* ------------------------------------------------------------------------- */

/* One AEAD chunk: len(2) | tag(16) | ciphertext. `len` is the plaintext length
 * and the tag is AES-128-GCM over the ciphertext with the 2-byte chunk counter
 * (big endian, zero padded to 12 bytes) as the nonce. */
#define NI_VMESS_OVERHEAD (2u + NI_VMESS_TAG_LEN)

/* Encrypt one chunk. Returns the number of bytes written, or 0 when the buffer
 * is too small or the plaintext exceeds NI_VMESS_CHUNK_MAX. Counter 0 is the
 * first chunk of a direction. */
size_t ni_vmess_seal_chunk(const uint8_t key[NI_VMESS_KEY_LEN], uint16_t counter,
                           const uint8_t *plain, size_t len, uint8_t *out, size_t cap);

/* Open one chunk. Returns the plaintext length, or -1 when the frame is
 * malformed or the tag does not verify — the honest "this is not a working
 * VMess server" signal. */
int ni_vmess_open_chunk(const uint8_t key[NI_VMESS_KEY_LEN], uint16_t counter,
                        const uint8_t *frame, size_t frame_len, uint8_t *out, size_t cap);

/* ------------------------------------------------------------------------- */
/* response                                                                   */
/* ------------------------------------------------------------------------- */

/* Smallest response header: response_v(1) option(1) command(1) command_len(1). */
#define NI_VMESS_RESP_HDR_MIN 4u

/* How many more bytes of the response header are needed. Returns 0 when enough
 * have been read, -1 when the bytes already read cannot be a VMess response
 * header (which is what separates "wrong server" from "need more bytes"). */
int ni_vmess_response_need(const uint8_t *seen, size_t seen_len);

/* Tunnel state once the response header has been consumed. */
typedef struct {
    uint8_t key[NI_VMESS_KEY_LEN];
    bool encrypted; /* false when the negotiated security is "none" */
} ni_vmess_stream_t;

/* Set up the response stream from the response header. Verifies the response
 * version echo; the reply body is keyed with the request body key, which is what
 * the reference server derives. Returns false on any inconsistency. */
bool ni_vmess_open_response(const uint8_t *hdr, size_t hdr_len, const ni_vmess_conn_t *conn,
                            ni_vmess_stream_t *out);

/* Seal/open one tunnelled chunk with the response stream. `seal` is used by the
 * host test; the device reads with `open`. */
size_t ni_vmess_seal_stream_chunk(const ni_vmess_stream_t *s, uint16_t counter,
                                  const uint8_t *plain, size_t len, uint8_t *out,
                                  size_t cap);
int ni_vmess_open_stream_chunk(const ni_vmess_stream_t *s, uint16_t counter,
                               const uint8_t *frame, size_t frame_len, uint8_t *out,
                               size_t cap);

#endif /* NODEINSP_VMESS_H */

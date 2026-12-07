/* BearSSL client used to emit (and complete) a TLS handshake for fingerprinting.
 *
 * BearSSL validates certificates strictly and has no "insecure" switch, so
 * against the self-signed loopback server it would otherwise abort with
 * BR_ERR_X509_NOT_TRUSTED (62) right after sending its ClientHello. To finish
 * the handshake like the other clients, we load the server's self-signed
 * certificate (cert.pem) at runtime and install it as a trust anchor. The
 * ClientHello itself is unchanged by this; only certificate validation is.
 *
 * Usage: bear_cli [path/to/cert.pem]   (defaults to ./cert.pem; host localhost:4443)
 */
#include <bearssl.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* kept alive for the whole program: the trust anchor's key points into here */
static br_x509_decoder_context g_xc;
static unsigned char g_dn[2048];
static size_t g_dn_len = 0;
static unsigned char g_der[8192];
static size_t g_der_len = 0;

static void dn_append(void *ctx, const void *buf, size_t len) {
  (void)ctx;
  if (g_dn_len + len <= sizeof g_dn) { memcpy(g_dn + g_dn_len, buf, len); g_dn_len += len; }
}
static void der_append(void *ctx, const void *buf, size_t len) {
  (void)ctx;
  if (g_der_len + len <= sizeof g_der) { memcpy(g_der + g_der_len, buf, len); g_der_len += len; }
}

/* Load the first certificate in a PEM file and build a CA trust anchor from it. */
static int load_ta(const char *path, br_x509_trust_anchor *ta) {
  FILE *f = fopen(path, "rb");
  if (!f) return -1;
  br_pem_decoder_context pc;
  br_pem_decoder_init(&pc);
  br_pem_decoder_setdest(&pc, der_append, NULL);
  unsigned char in[1024];
  size_t rd; int have_der = 0;
  while (!have_der && (rd = fread(in, 1, sizeof in, f)) > 0) {
    size_t off = 0;
    while (off < rd) {
      off += br_pem_decoder_push(&pc, in + off, rd - off);
      switch (br_pem_decoder_event(&pc)) {
        case BR_PEM_BEGIN_OBJ: g_der_len = 0; break;
        case BR_PEM_END_OBJ:   have_der = 1; break;
        case BR_PEM_ERROR:     fclose(f); return -2;
      }
      if (have_der) break;
    }
  }
  fclose(f);
  if (!have_der) return -3;

  br_x509_decoder_init(&g_xc, dn_append, NULL);
  br_x509_decoder_push(&g_xc, g_der, g_der_len);
  if (br_x509_decoder_last_error(&g_xc) != 0) return -4;
  br_x509_pkey *pk = br_x509_decoder_get_pkey(&g_xc);
  if (!pk) return -5;

  ta->dn.data = g_dn;
  ta->dn.len  = g_dn_len;
  ta->flags   = BR_X509_TA_CA;   /* trust this self-signed cert as its own CA */
  ta->pkey    = *pk;             /* points into g_xc, which stays in scope */
  return 0;
}

int main(int argc, char **argv) {
  const char *capath = (argc > 1) ? argv[1] : "cert.pem";
  br_x509_trust_anchor ta;
  if (load_ta(capath, &ta) != 0) {
    fprintf(stderr, "bear_cli: could not load trust anchor from %s\n", capath);
    return 2;
  }

  br_ssl_client_context sc;
  br_x509_minimal_context xc;
  unsigned char iobuf[BR_SSL_BUFSIZE_BIDI];
  br_ssl_client_init_full(&sc, &xc, &ta, 1);   /* one trust anchor */
  br_ssl_engine_set_buffer(&sc.eng, iobuf, sizeof iobuf, 1);
  br_ssl_client_reset(&sc, "localhost", 0);

  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a; memset(&a, 0, sizeof a);
  a.sin_family = AF_INET; a.sin_port = htons(4443);
  inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
  if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) return 1;

  for (;;) {
    unsigned st = br_ssl_engine_current_state(&sc.eng);
    if (st & BR_SSL_CLOSED) break;
    if (st & BR_SSL_SENDAPP) break;            /* handshake complete */
    if (st & BR_SSL_SENDREC) {
      size_t len; unsigned char *buf = br_ssl_engine_sendrec_buf(&sc.eng, &len);
      int wr = write(s, buf, len); if (wr <= 0) break;
      br_ssl_engine_sendrec_ack(&sc.eng, (size_t)wr);
    } else if (st & BR_SSL_RECVREC) {
      size_t len; unsigned char *buf = br_ssl_engine_recvrec_buf(&sc.eng, &len);
      int rd = read(s, buf, len); if (rd <= 0) break;
      br_ssl_engine_recvrec_ack(&sc.eng, (size_t)rd);
    }
  }

  int err = br_ssl_engine_last_error(&sc.eng);
  if (err != 0) { fprintf(stderr, "bear_cli: handshake error %d\n", err); return err; }
  return 0;
}

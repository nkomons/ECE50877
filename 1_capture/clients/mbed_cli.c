#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
int main(void){
  mbedtls_net_context fd; mbedtls_net_init(&fd);
  mbedtls_ssl_context ssl; mbedtls_ssl_init(&ssl);
  mbedtls_ssl_config conf; mbedtls_ssl_config_init(&conf);
  mbedtls_entropy_context ent; mbedtls_entropy_init(&ent);
  mbedtls_ctr_drbg_context rng; mbedtls_ctr_drbg_init(&rng);
  mbedtls_ctr_drbg_seed(&rng, mbedtls_entropy_func, &ent, (const unsigned char*)"ab",2);
  if(mbedtls_net_connect(&fd,"127.0.0.1","4443",MBEDTLS_NET_PROTO_TCP)!=0) return 1;
  mbedtls_ssl_config_defaults(&conf,MBEDTLS_SSL_IS_CLIENT,MBEDTLS_SSL_TRANSPORT_STREAM,MBEDTLS_SSL_PRESET_DEFAULT);
  mbedtls_ssl_conf_authmode(&conf,MBEDTLS_SSL_VERIFY_NONE);
  mbedtls_ssl_conf_rng(&conf,mbedtls_ctr_drbg_random,&rng);
  mbedtls_ssl_setup(&ssl,&conf);
  mbedtls_ssl_set_hostname(&ssl,"localhost");
  mbedtls_ssl_set_bio(&ssl,&fd,mbedtls_net_send,mbedtls_net_recv,NULL);
  mbedtls_ssl_handshake(&ssl);
  return 0;
}

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
int main(void){
  wolfSSL_Init();
  WOLFSSL_CTX* ctx=wolfSSL_CTX_new(wolfSSLv23_client_method());
  if(!ctx) return 1;
  wolfSSL_CTX_set_verify(ctx,WOLFSSL_VERIFY_NONE,0);
  int s=socket(AF_INET,SOCK_STREAM,0);
  struct sockaddr_in a; a.sin_family=AF_INET; a.sin_port=htons(4443);
  inet_pton(AF_INET,"127.0.0.1",&a.sin_addr);
  if(connect(s,(struct sockaddr*)&a,sizeof(a))!=0) return 1;
  WOLFSSL* ssl=wolfSSL_new(ctx); wolfSSL_set_fd(ssl,s);
  wolfSSL_connect(ssl);
  return 0;
}

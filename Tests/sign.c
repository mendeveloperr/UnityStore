#include "UnitySigner.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <openssl/pkcs12.h>
int main(int argc,char **argv){
 assert(argc==5);
 unsigned char buf[50000],cert[10000],out[50000];
 FILE *p=fopen(argv[1],"rb"),*c=fopen(argv[2],"rb");
 assert(p && c);
 int n=fread(buf,1,sizeof buf,p),m=fread(cert,1,sizeof cert,c);
 int r=USPrepare(buf,n,argv[3],cert,m,"temporary",out,sizeof out);
 if(atoi(argv[4])<=0){assert(r==atoi(argv[4]));return 0;}
 assert(r>0);
 const unsigned char *ptr=out;
 PKCS12 *pk=d2i_PKCS12(NULL,&ptr,r);
 EVP_PKEY *key=NULL;
 X509 *leaf=NULL;
 assert(pk && PKCS12_parse(pk,"temporary",&key,&leaf,NULL));
 assert(X509_check_private_key(leaf,key));
 PKCS12_free(pk);EVP_PKEY_free(key);X509_free(leaf);
 return 0;
}

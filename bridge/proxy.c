/* Native PKCS#11 v2.20 proxy for the local CryptoIDA PC/SC service. */
#define _GNU_SOURCE
#include "pkcs11.h"
#include "protocol.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#ifdef __APPLE__
#include <os/log.h>
#endif

_Static_assert(sizeof(CK_ULONG)==8,"requires LP64");
_Static_assert(sizeof(CK_INFO)==88 && sizeof(CK_SLOT_INFO)==112 && sizeof(CK_TOKEN_INFO)==208 &&
               sizeof(CK_MECHANISM_INFO)==24 && sizeof(CK_SESSION_INFO)==32,"PKCS#11 layout");
static int fd=-1, initialized=0;
#ifdef MTOKEN_TEST_PIPE
static int test_read=-1,test_write=-1;
void mtoken_test_pipe(int r,int w){test_read=r;test_write=w;}
#endif
static pid_t owner=0;
static void trace(const char *stage,int code){
#ifdef __APPLE__
    os_log_t logger=os_log_create("com.cyreneai.mtokenbridge","pkcs11");
    os_log_error(logger,"mToken %{public}s pid=%{public}d result=%{public}d",stage,(int)getpid(),code);
#else
    (void)stage;(void)code;
#endif
}
#ifdef __APPLE__
__attribute__((constructor)) static void loaded(void){
#if defined(__arm64__) || defined(__aarch64__)
    trace("module loaded arm64",0);
#else
    trace("module loaded x86_64",0);
#endif
}
#endif
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
typedef struct { unsigned char *p; size_t n,cap,pos; int bad; } Buf;
static void wipe(void *p,size_t n){volatile unsigned char *v=p; while(n--) *v++=0;}
static void freebuf(Buf *b){if(b->p){wipe(b->p,b->cap);free(b->p);} memset(b,0,sizeof(*b));}
static void put(Buf *b,const void *p,size_t n){
    if(b->bad || n>RPC_LIMIT-b->n || (n&&!p)){b->bad=1;return;}
    if(n+b->n>b->cap){size_t cap=b->cap?b->cap:128; while(cap<n+b->n)cap*=2;
        unsigned char *next=malloc(cap); if(!next){b->bad=1;return;}
        if(b->p){memcpy(next,b->p,b->n);wipe(b->p,b->cap);free(b->p);} b->p=next;b->cap=cap;}
    if(n)memcpy(b->p+b->n,p,n); b->n+=n;
}
static void u(Buf*b,uint64_t v){unsigned char x[8];for(int i=0;i<8;i++)x[i]=(unsigned char)(v>>(8*i));put(b,x,8);}
static void blob(Buf*b,const void*p,CK_ULONG n){u(b,n);put(b,p,n);}
static uint64_t decode(const unsigned char*x){uint64_t v=0;for(int i=0;i<8;i++)v|=(uint64_t)x[i]<<(8*i);return v;}
static const unsigned char *take(Buf*b,size_t n){if(b->bad||n>b->n-b->pos){b->bad=1;return NULL;}const unsigned char*p=b->p+b->pos;b->pos+=n;return p;}
static uint64_t get(Buf*b){const unsigned char*p=take(b,8);return p?decode(p):0;}
static int transfer(void*p,size_t n,int send_it){
    unsigned char*b=p;while(n){ssize_t z;
#ifdef MTOKEN_TEST_PIPE
        z=send_it?write(test_write,b,n):read(test_read,b,n);
#elif defined(MSG_NOSIGNAL)
        if(send_it)z=send(fd,b,n,MSG_NOSIGNAL);else z=recv(fd,b,n,0);
#else
        if(send_it)z=send(fd,b,n,0);else z=recv(fd,b,n,0);
#endif
        if(z<0&&errno==EINTR)continue;if(z<=0)return -1;b+=z;n-=z;}return 0;
}
static void disconnect(void){
#ifdef MTOKEN_TEST_PIPE
    if(test_read>=0)close(test_read);if(test_write>=0)close(test_write);test_read=test_write=-1;
#else
    if(fd>=0)close(fd);
#endif
    fd=-1;initialized=0;owner=0;}
static int connect_local(void){
#ifdef MTOKEN_TEST_PIPE
    if(test_read<0||test_write<0)return -1;fd=test_read;owner=getpid();return 0;
#else
    char dir[80],path[104];struct stat s;
    snprintf(dir,sizeof(dir),"/tmp/sovereign-token-%lu",(unsigned long)getuid());
    snprintf(path,sizeof(path),"%s/bridge.sock",dir);
    if(lstat(dir,&s)){trace("socket directory lstat failed",errno);return -1;}
    if(!S_ISDIR(s.st_mode)||s.st_uid!=getuid()||(s.st_mode&077)){trace("socket directory identity or mode rejected",0);return -1;}
    if(lstat(path,&s)){trace("socket file lstat failed",errno);return -1;}
    if(!S_ISSOCK(s.st_mode)||s.st_uid!=getuid()||(s.st_mode&077)){trace("socket identity or mode rejected",0);return -1;}
    fd=socket(AF_UNIX,SOCK_STREAM,0);if(fd<0){trace("socket creation failed",errno);return -1;}
    struct sockaddr_un addr;memset(&addr,0,sizeof(addr));addr.sun_family=AF_UNIX;
    if(strlen(path)>=sizeof(addr.sun_path)){disconnect();return -1;}strcpy(addr.sun_path,path);
#ifdef __APPLE__
    addr.sun_len=sizeof(addr); int yes=1;setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof(yes));
#endif
    struct timeval tv={30,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
    if(connect(fd,(struct sockaddr*)&addr,sizeof(addr))){trace("socket connect failed",errno);disconnect();return -1;}
#ifdef __APPLE__
    uid_t peer;gid_t group;if(getpeereid(fd,&peer,&group)){trace("getpeereid failed",errno);disconnect();return -1;}
    if(peer!=getuid()){trace("peer uid rejected",0);disconnect();return -1;}
#elif defined(__linux__)
    struct ucred peer;socklen_t plen=sizeof(peer);if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&plen)||peer.uid!=getuid()){disconnect();return -1;}
#endif
    owner=getpid();trace("local socket connected",0);return 0;
#endif
}
/* Caller holds global lock for initialization/finalization or invoke() below. */
static CK_RV rpc(Buf*q,Buf*r){
    if(q->bad)return CKR_ARGUMENTS_BAD;
    if(fd<0||owner!=getpid())return CKR_CRYPTOKI_NOT_INITIALIZED;
    unsigned char n[8];for(int i=0;i<8;i++)n[i]=(unsigned char)((uint64_t)q->n>>(i*8));
    if(transfer(n,8,1)||transfer(q->p,q->n,1)||transfer(n,8,0))goto error;
    uint64_t len=decode(n);if(len<8||len>RPC_LIMIT)goto error;
    r->p=malloc(len);if(!r->p)goto error;r->n=r->cap=len;
    if(transfer(r->p,len,0))goto error;
    return get(r);
error: trace("RPC send or receive failed",errno);disconnect();return CKR_DEVICE_ERROR;
}
static CK_RV invoke(Buf*q,Buf*r){pthread_mutex_lock(&lock);CK_RV rv=initialized?rpc(q,r):CKR_CRYPTOKI_NOT_INITIALIZED;pthread_mutex_unlock(&lock);freebuf(q);return rv;}
#define BEGIN(op) Buf q={0},r={0};u(&q,op)
#define END() do{CK_RV rv=invoke(&q,&r);freebuf(&r);return rv;}while(0)
CK_RV C_Initialize(CK_VOID_PTR args){
    trace("C_Initialize called",0);
    if(args&&((CK_C_INITIALIZE_ARGS_PTR)args)->pReserved)return CKR_ARGUMENTS_BAD;
    pthread_mutex_lock(&lock);if(initialized){pthread_mutex_unlock(&lock);return CKR_CRYPTOKI_ALREADY_INITIALIZED;}
    if(connect_local()){trace("C_Initialize connection failed",0x30);pthread_mutex_unlock(&lock);return CKR_DEVICE_ERROR;}
    BEGIN(OP_INIT);u(&q,RPC_MAGIC);CK_RV rv=rpc(&q,&r);if(rv==CKR_OK)initialized=1;else disconnect();
    freebuf(&q);freebuf(&r);pthread_mutex_unlock(&lock);trace("C_Initialize result",(int)rv);return rv;
}
CK_RV C_Finalize(CK_VOID_PTR p){if(p)return CKR_ARGUMENTS_BAD;pthread_mutex_lock(&lock);
    if(!initialized){pthread_mutex_unlock(&lock);return CKR_CRYPTOKI_NOT_INITIALIZED;}
    BEGIN(OP_FINAL);CK_RV rv=rpc(&q,&r);freebuf(&q);freebuf(&r);disconnect();pthread_mutex_unlock(&lock);return rv;}
static CK_RV fixed(Buf*q,void*out,size_t size){
    if(!out){freebuf(q);return CKR_ARGUMENTS_BAD;}u(q,size);Buf r={0};CK_RV rv=invoke(q,&r);
    if(rv==CKR_OK){const unsigned char*p=take(&r,size);if(!p||r.pos!=r.n)rv=CKR_DEVICE_ERROR;else memcpy(out,p,size);}
    freebuf(&r);return rv;}
CK_RV C_GetInfo(CK_INFO_PTR out){Buf q={0};u(&q,OP_INFO);return fixed(&q,out,sizeof(*out));}
CK_RV C_GetSlotInfo(CK_SLOT_ID h,CK_SLOT_INFO_PTR out){Buf q={0};u(&q,OP_SLOT_INFO);u(&q,h);return fixed(&q,out,sizeof(*out));}
CK_RV C_GetTokenInfo(CK_SLOT_ID h,CK_TOKEN_INFO_PTR out){Buf q={0};u(&q,OP_TOKEN_INFO);u(&q,h);return fixed(&q,out,sizeof(*out));}
CK_RV C_GetMechanismInfo(CK_SLOT_ID h,CK_MECHANISM_TYPE t,CK_MECHANISM_INFO_PTR out){Buf q={0};u(&q,OP_MECH_INFO);u(&q,h);u(&q,t);return fixed(&q,out,sizeof(*out));}
CK_RV C_GetSessionInfo(CK_SESSION_HANDLE h,CK_SESSION_INFO_PTR out){Buf q={0};u(&q,OP_SESSION_INFO);u(&q,h);return fixed(&q,out,sizeof(*out));}
static CK_RV list(unsigned op,CK_ULONG arg,CK_ULONG_PTR out,CK_ULONG_PTR n){
    if(!n)return CKR_ARGUMENTS_BAD;CK_ULONG cap=out?*n:~0UL;
    BEGIN(op);u(&q,arg);u(&q,cap);CK_RV rv=invoke(&q,&r);
    if(rv==CKR_OK||rv==CKR_BUFFER_TOO_SMALL){uint64_t count=get(&r);if(count>4096||r.bad)rv=CKR_DEVICE_ERROR;
        else{*n=count;if(rv==CKR_OK&&out){if(count>cap||r.n-r.pos!=count*8)rv=CKR_DEVICE_ERROR;
            else for(uint64_t i=0;i<count;i++)out[i]=get(&r);}}}
    freebuf(&r);return rv;}
CK_RV C_GetSlotList(CK_BBOOL present,CK_SLOT_ID_PTR out,CK_ULONG_PTR n){return list(OP_SLOTS,present,out,n);}
CK_RV C_GetMechanismList(CK_SLOT_ID h,CK_MECHANISM_TYPE_PTR out,CK_ULONG_PTR n){return list(OP_MECHS,h,out,n);}
static CK_RV number(Buf*q,CK_ULONG_PTR out){if(!out){freebuf(q);return CKR_ARGUMENTS_BAD;}Buf r={0};CK_RV rv=invoke(q,&r);
    if(rv==CKR_OK){CK_ULONG v=get(&r);if(r.bad||r.pos!=r.n)rv=CKR_DEVICE_ERROR;else *out=v;}freebuf(&r);return rv;}
CK_RV C_OpenSession(CK_SLOT_ID h, CK_FLAGS flags, CK_VOID_PTR app, CK_NOTIFY notify, CK_SESSION_HANDLE_PTR out){
    (void)app;(void)notify;Buf q={0};u(&q,OP_OPEN);u(&q,h);u(&q,flags);return number(&q,out);}
CK_RV C_CloseSession(CK_SESSION_HANDLE h){BEGIN(OP_CLOSE);u(&q,h);END();}
CK_RV C_CloseAllSessions(CK_SLOT_ID h){BEGIN(OP_CLOSE_ALL);u(&q,h);END();}
CK_RV C_Logout(CK_SESSION_HANDLE h){BEGIN(OP_LOGOUT);u(&q,h);END();}
CK_RV C_Login(CK_SESSION_HANDLE h,CK_USER_TYPE type,CK_UTF8CHAR_PTR pin,CK_ULONG n){
    if(type!=CKU_USER||!pin||!n||n>128)return CKR_ARGUMENTS_BAD;BEGIN(OP_LOGIN);u(&q,h);u(&q,type);blob(&q,pin,n);END();}
CK_RV C_FindObjectsInit(CK_SESSION_HANDLE h,CK_ATTRIBUTE_PTR a,CK_ULONG n){
    if(n>128||(!a&&n))return CKR_ARGUMENTS_BAD;BEGIN(OP_FIND_INIT);u(&q,h);u(&q,n);
    for(CK_ULONG i=0;i<n;i++){u(&q,a[i].type);if(a[i].ulValueLen>65536){q.bad=1;break;}blob(&q,a[i].pValue,a[i].ulValueLen);}END();}
CK_RV C_FindObjects(CK_SESSION_HANDLE h,CK_OBJECT_HANDLE_PTR out,CK_ULONG cap,CK_ULONG_PTR n){
    if(!out||!n||!cap||cap>4096)return CKR_ARGUMENTS_BAD;BEGIN(OP_FIND);u(&q,h);u(&q,cap);CK_RV rv=invoke(&q,&r);
    if(rv==CKR_OK){CK_ULONG v=get(&r);if(r.bad||v>cap||r.n-r.pos!=v*8)rv=CKR_DEVICE_ERROR;
        else{*n=v;for(CK_ULONG i=0;i<v;i++)out[i]=get(&r);}}freebuf(&r);return rv;}
CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE h){BEGIN(OP_FIND_FINAL);u(&q,h);END();}
CK_RV C_GetObjectSize(CK_SESSION_HANDLE h,CK_OBJECT_HANDLE o,CK_ULONG_PTR size){
    Buf q={0};u(&q,OP_OBJECT_SIZE);u(&q,h);u(&q,o);return number(&q,size);}
CK_RV C_GetAttributeValue(CK_SESSION_HANDLE h,CK_OBJECT_HANDLE o,CK_ATTRIBUTE_PTR a,CK_ULONG n){
    if(!a||n>128)return CKR_ARGUMENTS_BAD;BEGIN(OP_ATTR);u(&q,h);u(&q,o);u(&q,n);
    for(CK_ULONG i=0;i<n;i++){u(&q,a[i].type);u(&q,a[i].pValue?a[i].ulValueLen:~0UL);}
    CK_RV rv=invoke(&q,&r);
    if(rv==CKR_OK||rv==CKR_BUFFER_TOO_SMALL||rv==CKR_ATTRIBUTE_SENSITIVE||rv==CKR_ATTRIBUTE_TYPE_INVALID){
        for(CK_ULONG i=0;i<n;i++){uint64_t len=get(&r),bytes=get(&r);const unsigned char*p=take(&r,bytes);
            if(r.bad||bytes>(a[i].pValue?a[i].ulValueLen:0)||bytes>len){rv=CKR_DEVICE_ERROR;break;}
            if(bytes)memcpy(a[i].pValue,p,bytes);a[i].ulValueLen=len;}
        if(r.pos!=r.n)rv=CKR_DEVICE_ERROR;
    }freebuf(&r);return rv;}
static CK_RV mech(unsigned op,CK_SESSION_HANDLE h,CK_MECHANISM_PTR m,CK_OBJECT_HANDLE key){
    if(!m||m->ulParameterLen>256)return CKR_ARGUMENTS_BAD;BEGIN(op);u(&q,h);u(&q,m->mechanism);blob(&q,m->pParameter,m->ulParameterLen);if(op==OP_SIGN_INIT)u(&q,key);END();}
CK_RV C_SignInit(CK_SESSION_HANDLE h,CK_MECHANISM_PTR m,CK_OBJECT_HANDLE key){return mech(OP_SIGN_INIT,h,m,key);}
CK_RV C_DigestInit(CK_SESSION_HANDLE h,CK_MECHANISM_PTR m){return mech(OP_DIGEST_INIT,h,m,0);}
static CK_RV output(unsigned op,CK_SESSION_HANDLE h,CK_BYTE_PTR data,CK_ULONG size,CK_BYTE_PTR out,CK_ULONG_PTR n){
    if(!n||size>RPC_LIMIT-64||(!data&&size))return CKR_ARGUMENTS_BAD;CK_ULONG cap=out?*n:~0UL;
    BEGIN(op);u(&q,h);if(op==OP_SIGN||op==OP_DIGEST)blob(&q,data,size);u(&q,cap);
    CK_RV rv=invoke(&q,&r);if(rv==CKR_OK||rv==CKR_BUFFER_TOO_SMALL){
        CK_ULONG len=get(&r),bytes=get(&r);const unsigned char*p=take(&r,bytes);
        if(r.bad||r.pos!=r.n||bytes>(out?cap:0)||bytes>len||(rv==CKR_OK&&out&&len!=bytes))rv=CKR_DEVICE_ERROR;
        else{*n=len;if(bytes)memcpy(out,p,bytes);}}freebuf(&r);return rv;}
CK_RV C_Sign(CK_SESSION_HANDLE h,CK_BYTE_PTR data,CK_ULONG n,CK_BYTE_PTR out,CK_ULONG_PTR len){return output(OP_SIGN,h,data,n,out,len);}
CK_RV C_SignFinal(CK_SESSION_HANDLE h,CK_BYTE_PTR out,CK_ULONG_PTR len){return output(OP_SIGN_FINAL,h,NULL,0,out,len);}
CK_RV C_Digest(CK_SESSION_HANDLE h,CK_BYTE_PTR data,CK_ULONG n,CK_BYTE_PTR out,CK_ULONG_PTR len){return output(OP_DIGEST,h,data,n,out,len);}
CK_RV C_DigestFinal(CK_SESSION_HANDLE h,CK_BYTE_PTR out,CK_ULONG_PTR len){return output(OP_DIGEST_FINAL,h,NULL,0,out,len);}
static CK_RV update(unsigned op,CK_SESSION_HANDLE h,CK_BYTE_PTR p,CK_ULONG n){if(n>RPC_LIMIT-32||(!p&&n))return CKR_ARGUMENTS_BAD;
    BEGIN(op);u(&q,h);blob(&q,p,n);END();}
CK_RV C_SignUpdate(CK_SESSION_HANDLE h,CK_BYTE_PTR p,CK_ULONG n){return update(OP_SIGN_UPDATE,h,p,n);}
CK_RV C_DigestUpdate(CK_SESSION_HANDLE h,CK_BYTE_PTR p,CK_ULONG n){return update(OP_DIGEST_UPDATE,h,p,n);}
CK_RV C_GenerateRandom(CK_SESSION_HANDLE h,CK_BYTE_PTR p,CK_ULONG n){
    if(!p||n>65536)return CKR_ARGUMENTS_BAD;BEGIN(OP_RANDOM);u(&q,h);u(&q,n);CK_RV rv=invoke(&q,&r);
    if(rv==CKR_OK){const unsigned char*d=take(&r,n);if(!d||r.pos!=r.n)rv=CKR_DEVICE_ERROR;else memcpy(p,d,n);}freebuf(&r);return rv;}
CK_RV C_WaitForSlotEvent(CK_FLAGS flags,CK_SLOT_ID_PTR slot,CK_VOID_PTR reserved){(void)slot;if(reserved)return CKR_ARGUMENTS_BAD;return flags&CKF_DONT_BLOCK?CKR_NO_EVENT:CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_GetFunctionStatus(CK_SESSION_HANDLE h){(void)h;return CKR_FUNCTION_NOT_PARALLEL;}
CK_RV C_CancelFunction(CK_SESSION_HANDLE h){(void)h;return CKR_FUNCTION_NOT_PARALLEL;}
CK_RV C_InitToken(CK_SLOT_ID slot_id, unsigned char *pin,
		       unsigned long pin_len, unsigned char *label) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_InitPIN(CK_SESSION_HANDLE session, unsigned char *pin,
		       unsigned long pin_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_SetPIN(CK_SESSION_HANDLE session, unsigned char *old_pin,
		       unsigned long old_len, unsigned char *new_pin,
		       unsigned long new_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_GetOperationState(CK_SESSION_HANDLE session,
		       unsigned char *operation_state,
		       unsigned long *operation_state_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_SetOperationState(CK_SESSION_HANDLE session,
		       unsigned char *operation_state,
		       unsigned long operation_state_len,
		       CK_OBJECT_HANDLE encryption_key,
		       CK_OBJECT_HANDLE authentication_key) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_CreateObject(CK_SESSION_HANDLE session,
		       struct _CK_ATTRIBUTE *templ,
		       unsigned long count, CK_OBJECT_HANDLE *object) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_CopyObject(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object,
		       struct _CK_ATTRIBUTE *templ, unsigned long count,
		       CK_OBJECT_HANDLE *new_object) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_DestroyObject(CK_SESSION_HANDLE session,
		       CK_OBJECT_HANDLE object) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_SetAttributeValue(CK_SESSION_HANDLE session,
		       CK_OBJECT_HANDLE object,
		       struct _CK_ATTRIBUTE *templ,
		       unsigned long count) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_EncryptInit(CK_SESSION_HANDLE session,
		       struct _CK_MECHANISM *mechanism,
		       CK_OBJECT_HANDLE key) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_Encrypt(CK_SESSION_HANDLE session,
		       unsigned char *data, unsigned long data_len,
		       unsigned char *encrypted_data,
		       unsigned long *encrypted_data_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_EncryptUpdate(CK_SESSION_HANDLE session,
		       unsigned char *part, unsigned long part_len,
		       unsigned char *encrypted_part,
		       unsigned long *encrypted_part_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_EncryptFinal(CK_SESSION_HANDLE session,
		       unsigned char *last_encrypted_part,
		       unsigned long *last_encrypted_part_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_DecryptInit(CK_SESSION_HANDLE session,
		       struct _CK_MECHANISM *mechanism,
		       CK_OBJECT_HANDLE key) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_Decrypt(CK_SESSION_HANDLE session,
		       unsigned char *encrypted_data,
		       unsigned long encrypted_data_len,
		       unsigned char *data, unsigned long *data_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_DecryptUpdate(CK_SESSION_HANDLE session,
		       unsigned char *encrypted_part,
		       unsigned long encrypted_part_len,
		       unsigned char *part, unsigned long *part_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_DecryptFinal(CK_SESSION_HANDLE session,
		       unsigned char *last_part,
		       unsigned long *last_part_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_DigestKey(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_SignRecoverInit(CK_SESSION_HANDLE session,
		       struct _CK_MECHANISM *mechanism,
		       CK_OBJECT_HANDLE key) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_SignRecover(CK_SESSION_HANDLE session,
		       unsigned char *data, unsigned long data_len,
		       unsigned char *signature,
		       unsigned long *signature_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_VerifyInit(CK_SESSION_HANDLE session,
		       struct _CK_MECHANISM *mechanism,
		       CK_OBJECT_HANDLE key) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_Verify(CK_SESSION_HANDLE session,
		       unsigned char *data, unsigned long data_len,
		       unsigned char *signature,
		       unsigned long signature_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_VerifyUpdate(CK_SESSION_HANDLE session,
		       unsigned char *part, unsigned long part_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_VerifyFinal(CK_SESSION_HANDLE session,
		       unsigned char *signature,
		       unsigned long signature_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_VerifyRecoverInit(CK_SESSION_HANDLE session,
		       struct _CK_MECHANISM *mechanism,
		       CK_OBJECT_HANDLE key) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_VerifyRecover(CK_SESSION_HANDLE session,
		       unsigned char *signature,
		       unsigned long signature_len,
		       unsigned char *data,
		       unsigned long *data_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_DigestEncryptUpdate(CK_SESSION_HANDLE session,
		       unsigned char *part, unsigned long part_len,
		       unsigned char *encrypted_part,
		       unsigned long *encrypted_part_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_DecryptDigestUpdate(CK_SESSION_HANDLE session,
		       unsigned char *encrypted_part,
		       unsigned long encrypted_part_len,
		       unsigned char *part,
		       unsigned long *part_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_SignEncryptUpdate(CK_SESSION_HANDLE session,
		       unsigned char *part, unsigned long part_len,
		       unsigned char *encrypted_part,
		       unsigned long *encrypted_part_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_DecryptVerifyUpdate(CK_SESSION_HANDLE session,
		       unsigned char *encrypted_part,
		       unsigned long encrypted_part_len,
		       unsigned char *part,
		       unsigned long *part_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_GenerateKey(CK_SESSION_HANDLE session,
		       struct _CK_MECHANISM *mechanism,
		       struct _CK_ATTRIBUTE *templ,
		       unsigned long count,
		       CK_OBJECT_HANDLE *key) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_GenerateKeyPair(CK_SESSION_HANDLE session,
		       struct _CK_MECHANISM *mechanism,
		       struct _CK_ATTRIBUTE *public_key_template,
		       unsigned long public_key_attribute_count,
		       struct _CK_ATTRIBUTE *private_key_template,
		       unsigned long private_key_attribute_count,
		       CK_OBJECT_HANDLE *public_key,
		       CK_OBJECT_HANDLE *private_key) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_WrapKey(CK_SESSION_HANDLE session,
		       struct _CK_MECHANISM *mechanism,
		       CK_OBJECT_HANDLE wrapping_key,
		       CK_OBJECT_HANDLE key,
		       unsigned char *wrapped_key,
		       unsigned long *wrapped_key_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_UnwrapKey(CK_SESSION_HANDLE session,
		       struct _CK_MECHANISM *mechanism,
		       CK_OBJECT_HANDLE unwrapping_key,
		       unsigned char *wrapped_key,
		       unsigned long wrapped_key_len,
		       struct _CK_ATTRIBUTE *templ,
		       unsigned long attribute_count,
		       CK_OBJECT_HANDLE *key) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_DeriveKey(CK_SESSION_HANDLE session,
		       struct _CK_MECHANISM *mechanism,
		       CK_OBJECT_HANDLE base_key,
		       struct _CK_ATTRIBUTE *templ,
		       unsigned long attribute_count,
		       CK_OBJECT_HANDLE *key) {return CKR_FUNCTION_NOT_SUPPORTED;}
CK_RV C_SeedRandom(CK_SESSION_HANDLE session, unsigned char *seed,
		       unsigned long seed_len) {return CKR_FUNCTION_NOT_SUPPORTED;}
static CK_FUNCTION_LIST functions={.version={2,20},
.C_Initialize=C_Initialize,
.C_Finalize=C_Finalize,
.C_GetInfo=C_GetInfo,
.C_GetFunctionList=C_GetFunctionList,
.C_GetSlotList=C_GetSlotList,
.C_GetSlotInfo=C_GetSlotInfo,
.C_GetTokenInfo=C_GetTokenInfo,
.C_GetMechanismList=C_GetMechanismList,
.C_GetMechanismInfo=C_GetMechanismInfo,
.C_InitToken=C_InitToken,
.C_InitPIN=C_InitPIN,
.C_SetPIN=C_SetPIN,
.C_OpenSession=C_OpenSession,
.C_CloseSession=C_CloseSession,
.C_CloseAllSessions=C_CloseAllSessions,
.C_GetSessionInfo=C_GetSessionInfo,
.C_GetOperationState=C_GetOperationState,
.C_SetOperationState=C_SetOperationState,
.C_Login=C_Login,
.C_Logout=C_Logout,
.C_CreateObject=C_CreateObject,
.C_CopyObject=C_CopyObject,
.C_DestroyObject=C_DestroyObject,
.C_GetObjectSize=C_GetObjectSize,
.C_GetAttributeValue=C_GetAttributeValue,
.C_SetAttributeValue=C_SetAttributeValue,
.C_FindObjectsInit=C_FindObjectsInit,
.C_FindObjects=C_FindObjects,
.C_FindObjectsFinal=C_FindObjectsFinal,
.C_EncryptInit=C_EncryptInit,
.C_Encrypt=C_Encrypt,
.C_EncryptUpdate=C_EncryptUpdate,
.C_EncryptFinal=C_EncryptFinal,
.C_DecryptInit=C_DecryptInit,
.C_Decrypt=C_Decrypt,
.C_DecryptUpdate=C_DecryptUpdate,
.C_DecryptFinal=C_DecryptFinal,
.C_DigestInit=C_DigestInit,
.C_Digest=C_Digest,
.C_DigestUpdate=C_DigestUpdate,
.C_DigestKey=C_DigestKey,
.C_DigestFinal=C_DigestFinal,
.C_SignInit=C_SignInit,
.C_Sign=C_Sign,
.C_SignUpdate=C_SignUpdate,
.C_SignFinal=C_SignFinal,
.C_SignRecoverInit=C_SignRecoverInit,
.C_SignRecover=C_SignRecover,
.C_VerifyInit=C_VerifyInit,
.C_Verify=C_Verify,
.C_VerifyUpdate=C_VerifyUpdate,
.C_VerifyFinal=C_VerifyFinal,
.C_VerifyRecoverInit=C_VerifyRecoverInit,
.C_VerifyRecover=C_VerifyRecover,
.C_DigestEncryptUpdate=C_DigestEncryptUpdate,
.C_DecryptDigestUpdate=C_DecryptDigestUpdate,
.C_SignEncryptUpdate=C_SignEncryptUpdate,
.C_DecryptVerifyUpdate=C_DecryptVerifyUpdate,
.C_GenerateKey=C_GenerateKey,
.C_GenerateKeyPair=C_GenerateKeyPair,
.C_WrapKey=C_WrapKey,
.C_UnwrapKey=C_UnwrapKey,
.C_DeriveKey=C_DeriveKey,
.C_SeedRandom=C_SeedRandom,
.C_GenerateRandom=C_GenerateRandom,
.C_GetFunctionStatus=C_GetFunctionStatus,
.C_CancelFunction=C_CancelFunction,
.C_WaitForSlotEvent=C_WaitForSlotEvent,
};
CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR out){trace("C_GetFunctionList called",0);if(!out)return CKR_ARGUMENTS_BAD;*out=&functions;return CKR_OK;}

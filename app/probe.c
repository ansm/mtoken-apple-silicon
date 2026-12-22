/* Native read-only status probe. No login, PIN, signing or key access. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include <PCSC/winscard.h>
#include <Security/Security.h>
#include "pkcs11.h"

static int readers(void) {
    SCARDCONTEXT context;
    int32_t rv=SCardEstablishContext(SCARD_SCOPE_USER,NULL,NULL,&context);
    if(rv!=SCARD_S_SUCCESS){puts("READER_ERROR");return 2;}
    char buf[8192]; uint32_t n=sizeof(buf);
    rv=SCardListReaders(context,NULL,buf,&n);
    SCardReleaseContext(context);
    if((uint32_t)rv==(uint32_t)SCARD_E_NO_READERS_AVAILABLE){puts("READERS 0");return 0;}
    if(rv!=SCARD_S_SUCCESS || n>sizeof(buf)){puts("READER_ERROR");return 2;}
    size_t count=0; const char *name="Longmai mToken CryptoIDA";
    for(char *p=buf;p<buf+n && *p;) {
        size_t len=strnlen(p,(size_t)(buf+n-p));
        if(len==(size_t)(buf+n-p))break;
        size_t prefix=strlen(name);
        if(!strncmp(p,name,prefix)&&(len==prefix||p[prefix]==' '))count++;
        p+=len+1;
    }
    printf("READERS %zu\n",count);return 0;
}

static int valid_driver(const char *path) {
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), false);
    if (!url) return 0;
    SecStaticCodeRef code = NULL;
    SecRequirementRef requirement = NULL;
    OSStatus status = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
    CFRelease(url);
    if (status == errSecSuccess)
        status = SecRequirementCreateWithString(
            CFSTR("anchor apple generic and certificate leaf[subject.OU] = \"4M7RX53G2N\""),
            kSecCSDefaultFlags, &requirement);
    if (status == errSecSuccess)
        status = SecStaticCodeCheckValidity(code, kSecCSDefaultFlags, requirement);
    if (requirement) CFRelease(requirement);
    if (code) CFRelease(code);
    return status == errSecSuccess;
}

static int check(const char *path) {
    if (!valid_driver(path)) {puts("PROBE_ERROR driver signature");return 2;}
    void *d=dlopen(path,RTLD_NOW|RTLD_LOCAL);
    if(!d){puts("PROBE_ERROR load");return 2;}
    CK_RV (*get_list)(CK_FUNCTION_LIST_PTR_PTR)=dlsym(d,"C_GetFunctionList");
    CK_FUNCTION_LIST_PTR f=NULL;
    CK_RV rv=CKR_GENERAL_ERROR; CK_SESSION_HANDLE h=0; int opened=0,init=0,found=0;
    CK_ULONG n=0, certs=0; CK_SLOT_ID slot; CK_OBJECT_HANDLE obj[32];
    CK_OBJECT_CLASS cls=CKO_CERTIFICATE;
    CK_ATTRIBUTE a={CKA_CLASS,&cls,sizeof(cls)};
    const char *stage="function list";
    if(!get_list || (rv=get_list(&f))!=CKR_OK || !f)goto done;
    stage="initialize";rv=f->C_Initialize(NULL);if(rv!=CKR_OK)goto done;init=1;
    stage="slot count";rv=f->C_GetSlotList(CK_TRUE,NULL,&n);if(rv!=CKR_OK)goto done;
    if(n!=1){printf("PROBE_SLOTS %lu\n",n);rv=CKR_OK;goto done;}
    n=1;stage="slot list";rv=f->C_GetSlotList(CK_TRUE,&slot,&n);if(rv!=CKR_OK)goto done;
    stage="open session";rv=f->C_OpenSession(slot,CKF_SERIAL_SESSION,NULL,NULL,&h);if(rv!=CKR_OK)goto done;opened=1;
    stage="find certificates";rv=f->C_FindObjectsInit(h,&a,1);if(rv!=CKR_OK)goto done;found=1;
    stage="list certificates";rv=f->C_FindObjects(h,obj,32,&certs);if(rv!=CKR_OK)goto done;
    if(certs>32){rv=CKR_GENERAL_ERROR;goto done;}
    /* Query only certificate size, never private-key attributes. */
    for(CK_ULONG i=0;i<certs;i++){
        CK_ATTRIBUTE val={CKA_VALUE,NULL,0};
        stage="certificate size";rv=f->C_GetAttributeValue(h,obj[i],&val,1);
        if(rv!=CKR_OK || val.ulValueLen==0 || val.ulValueLen>65536){if(rv==CKR_OK)rv=CKR_GENERAL_ERROR;goto done;}
        unsigned char *der=malloc(val.ulValueLen);
        if(!der){rv=CKR_HOST_MEMORY;goto done;}
        val.pValue=der;stage="certificate read";rv=f->C_GetAttributeValue(h,obj[i],&val,1);
        free(der);if(rv!=CKR_OK)goto done;
    }
    printf("CERTIFICATES %lu\n",certs);
done:
    if(found) f->C_FindObjectsFinal(h);
    if(opened) f->C_CloseSession(h);
    if(init) f->C_Finalize(NULL);
    dlclose(d);
    if(rv!=CKR_OK){printf("PROBE_ERROR %s 0x%lx\n",stage,rv);return 2;}
    return 0;
}
int main(int argc,char **argv){
    alarm(35);
    if(argc==2&&!strcmp(argv[1],"--readers"))return readers();
    if(argc==3&&!strcmp(argv[1],"--check"))return check(argv[2]);
    return 2;
}

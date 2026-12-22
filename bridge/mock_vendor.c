/* Test fixture only. No token access and no real signature. */
#include "pkcs11.h"
#include <string.h>
static int logged=0, findclass=1, signactive=0,init=0;
CK_RV C_Initialize(void *a){(void)a;init=1;return 0;}
CK_RV C_Finalize(void *a){(void)a;init=logged=signactive=0;return 0;}
CK_RV C_GetInfo(CK_INFO_PTR a){memset(a,0,sizeof(*a));a->cryptokiVersion.major=2;a->cryptokiVersion.minor=20;return 0;}
CK_RV C_GetSlotList(CK_BBOOL p,CK_SLOT_ID_PTR a,CK_ULONG_PTR n){(void)p;if(a&&*n<1){*n=1;return CKR_BUFFER_TOO_SMALL;}if(a)a[0]=0;*n=1;return 0;}
CK_RV C_GetSlotInfo(CK_SLOT_ID s,CK_SLOT_INFO_PTR a){(void)s;memset(a,0,sizeof(*a));a->flags=CKF_TOKEN_PRESENT;return 0;}
CK_RV C_GetTokenInfo(CK_SLOT_ID s,CK_TOKEN_INFO_PTR a){(void)s;memset(a,0,sizeof(*a));memset(a->label,' ',32);memcpy(a->label,"Mock CryptoIDA",14);return 0;}
CK_RV C_GetMechanismList(CK_SLOT_ID s,CK_MECHANISM_TYPE_PTR a,CK_ULONG_PTR n){(void)s;if(a&&*n<3){*n=3;return CKR_BUFFER_TOO_SMALL;}if(a){a[0]=1;a[1]=0x40;a[2]=0xdead;}*n=3;return 0;}
CK_RV C_GetMechanismInfo(CK_SLOT_ID s,CK_MECHANISM_TYPE t,CK_MECHANISM_INFO_PTR a){(void)s;(void)t;a->ulMinKeySize=2048;a->ulMaxKeySize=2048;a->flags=CKF_SIGN;return 0;}
CK_RV C_OpenSession(CK_SLOT_ID s, CK_FLAGS f, void *a, CK_NOTIFY notify, CK_SESSION_HANDLE_PTR h){(void)s;(void)f;(void)a;(void)notify;*h=7;return 0;}
CK_RV C_CloseSession(CK_SESSION_HANDLE h){(void)h;return 0;}
CK_RV C_GetSessionInfo(CK_SESSION_HANDLE h, CK_SESSION_INFO_PTR a){(void)h;memset(a,0,sizeof(*a));a->state=logged?CKS_RO_USER_FUNCTIONS:CKS_RO_PUBLIC_SESSION;return 0;}
CK_RV C_FindObjectsInit(CK_SESSION_HANDLE h, CK_ATTRIBUTE_PTR a, CK_ULONG n){(void)h;findclass=n?*(CK_ULONG*)a[0].pValue:1;return 0;}
CK_RV C_FindObjects(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE_PTR a, CK_ULONG cap, CK_ULONG_PTR n){(void)h;if(cap){a[0]=findclass==3?9:8;*n=1;return 0;}return CKR_ARGUMENTS_BAD;}
CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE h){(void)h;return 0;}
CK_RV C_Login(CK_SESSION_HANDLE h, CK_USER_TYPE t, CK_UTF8CHAR_PTR pin, CK_ULONG n){(void)h;(void)t;if(n!=4||memcmp(pin,"test",4))return CKR_PIN_INCORRECT;logged=1;return 0;}
CK_RV C_Logout(CK_SESSION_HANDLE h){(void)h;logged=0;return 0;}
CK_RV C_GetAttributeValue(CK_SESSION_HANDLE h,CK_OBJECT_HANDLE o,CK_ATTRIBUTE_PTR a,CK_ULONG n){
 (void)h;for(CK_ULONG i=0;i<n;i++){CK_ULONG v=o==8?1:3;char cert[]="mockcert";void *p=&v; CK_ULONG len=8;
  if(a[i].type==CKA_VALUE){p=cert;len=8;}
  else if(a[i].type==CKA_MODULUS_BITS){v=2048;}
  else if(a[i].type!=CKA_CLASS){a[i].ulValueLen=~0UL;return CKR_ATTRIBUTE_TYPE_INVALID;}
  if(a[i].pValue){if(a[i].ulValueLen<len){a[i].ulValueLen=len;return CKR_BUFFER_TOO_SMALL;}memcpy(a[i].pValue,p,len);}a[i].ulValueLen=len;
 }return 0;
}
CK_RV C_SignInit(CK_SESSION_HANDLE h,CK_MECHANISM_PTR m,CK_OBJECT_HANDLE key){(void)h;if(!logged||key!=9||m->mechanism!=1)return CKR_KEY_HANDLE_INVALID;signactive=1;return 0;}
CK_RV C_Sign(CK_SESSION_HANDLE h,CK_BYTE_PTR p,CK_ULONG n,CK_BYTE_PTR out,CK_ULONG_PTR len){(void)h;if(!signactive)return CKR_OPERATION_NOT_INITIALIZED;if(!out||*len<256)return CKR_GENERAL_ERROR;if(n!=4||memcmp(p,"data",4))return CKR_ARGUMENTS_BAD;memset(out,0x42,256);*len=256;signactive=0;return 0;}

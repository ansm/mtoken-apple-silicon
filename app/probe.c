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

static void text(CFMutableDictionaryRef dict, CFStringRef key, const unsigned char *bytes, size_t count) {
    while (count && (bytes[count-1] == ' ' || bytes[count-1] == 0)) --count;
    CFStringRef string = CFStringCreateWithBytes(NULL, bytes, count, kCFStringEncodingUTF8, false);
    if (string) { CFDictionarySetValue(dict, key, string); CFRelease(string); }
}

static void number(CFMutableDictionaryRef dict, CFStringRef key, CK_ULONG value) {
    if (value == CK_UNAVAILABLE_INFORMATION || value > INT64_MAX) return;
    int64_t integer = (int64_t)value;
    CFNumberRef number = CFNumberCreate(NULL, kCFNumberSInt64Type, &integer);
    if (number) { CFDictionarySetValue(dict, key, number); CFRelease(number); }
}

static void version(CFMutableDictionaryRef dict, CFStringRef key, CK_VERSION value) {
    CFStringRef string = CFStringCreateWithFormat(NULL, NULL, CFSTR("%u.%u"), value.major, value.minor);
    if (string) { CFDictionarySetValue(dict, key, string); CFRelease(string); }
}

static CFDataRef certificate_der(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object) {
    CK_ATTRIBUTE value = {CKA_VALUE, NULL, 0};
    if (f->C_GetAttributeValue(session, object, &value, 1) != CKR_OK ||
        value.ulValueLen == 0 || value.ulValueLen > 65536) return NULL;
    CK_ULONG capacity = value.ulValueLen;
    value.pValue = malloc(capacity);
    if (!value.pValue) return NULL;
    CK_RV rv = f->C_GetAttributeValue(session, object, &value, 1);
    CFDataRef data = NULL;
    if (rv == CKR_OK && value.ulValueLen && value.ulValueLen <= capacity)
        data = CFDataCreate(NULL, value.pValue, value.ulValueLen);
    free(value.pValue);
    return data;
}

static void read_certificates(CK_FUNCTION_LIST_PTR f, CK_SLOT_ID slot, CFMutableDictionaryRef device) {
    CK_SESSION_HANDLE session;
    CK_RV rv = f->C_OpenSession(slot, CKF_SERIAL_SESSION, NULL, NULL, &session);
    if (rv != CKR_OK) { number(device, CFSTR("certificateError"), rv); return; }
    CK_OBJECT_CLASS type = CKO_CERTIFICATE;
    CK_ATTRIBUTE filter = {CKA_CLASS, &type, sizeof(type)};
    rv = f->C_FindObjectsInit(session, &filter, 1);
    if (rv != CKR_OK) {
        number(device, CFSTR("certificateError"), rv);
        f->C_CloseSession(session);
        return;
    }

    CFMutableArrayRef certificates = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    CK_OBJECT_HANDLE objects[16];
    CK_ULONG found = 0, scanned = 0;
    do {
        rv = f->C_FindObjects(session, objects, 16, &found);
        if (rv != CKR_OK || found > 16 || scanned + found > 1024) {
            number(device, CFSTR("certificateError"), rv == CKR_OK ? CKR_GENERAL_ERROR : rv);
            break;
        }
        for (CK_ULONG index = 0; index < found; ++index) {
            CFDataRef data = certificate_der(f, session, objects[index]);
            if (data) { CFArrayAppendValue(certificates, data); CFRelease(data); }
            else number(device, CFSTR("certificateError"), CKR_ATTRIBUTE_VALUE_INVALID);
        }
        scanned += found;
    } while (found);
    f->C_FindObjectsFinal(session);
    f->C_CloseSession(session);
    CFDictionarySetValue(device, CFSTR("certificates"), certificates);
    CFRelease(certificates);
}

static void add_device(CK_FUNCTION_LIST_PTR f, CK_SLOT_ID slot, CFMutableArrayRef devices) {
    CK_TOKEN_INFO info;
    if (f->C_GetTokenInfo(slot, &info) != CKR_OK) return;
    CFMutableDictionaryRef device = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    number(device, CFSTR("slot"), slot);
    text(device, CFSTR("label"), info.label, sizeof(info.label));
    text(device, CFSTR("manufacturer"), info.manufacturerID, sizeof(info.manufacturerID));
    text(device, CFSTR("model"), info.model, sizeof(info.model));
    text(device, CFSTR("serial"), info.serialNumber, sizeof(info.serialNumber));
    version(device, CFSTR("hardware"), info.hardwareVersion);
    version(device, CFSTR("firmware"), info.firmwareVersion);
    number(device, CFSTR("minPIN"), info.ulMinPinLen);
    number(device, CFSTR("maxPIN"), info.ulMaxPinLen);
    number(device, CFSTR("publicTotal"), info.ulTotalPublicMemory);
    number(device, CFSTR("publicFree"), info.ulFreePublicMemory);
    number(device, CFSTR("flags"), info.flags);
    CK_SLOT_INFO slot_info;
    if (f->C_GetSlotInfo(slot, &slot_info) == CKR_OK)
        text(device, CFSTR("reader"), slot_info.slotDescription, sizeof(slot_info.slotDescription));
    read_certificates(f, slot, device);
    CFArrayAppendValue(devices, device);
    CFRelease(device);
}

static CK_RV list_devices(CK_FUNCTION_LIST_PTR f, CFMutableArrayRef devices) {
    CK_SLOT_ID slots[256];
    CK_ULONG count = 256;
    CK_RV rv = f->C_GetSlotList(CK_TRUE, slots, &count);
    if (rv != CKR_OK) return rv;
    if (count > 256) return CKR_GENERAL_ERROR;
    for (CK_ULONG index = 0; index < count; ++index) add_device(f, slots[index], devices);
    return CKR_OK;
}

static int inventory(const char *path) {
    if (!valid_driver(path)) { fputs("Could not verify the Longmai driver.\n", stderr); return 2; }
    void *library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!library) { fputs("Could not load the Longmai driver.\n", stderr); return 2; }
    CK_RV (*get_list)(CK_FUNCTION_LIST_PTR_PTR) = dlsym(library, "C_GetFunctionList");
    CK_FUNCTION_LIST_PTR f = NULL;
    CK_RV rv = get_list ? get_list(&f) : CKR_GENERAL_ERROR;
    if (rv == CKR_OK) rv = f ? f->C_Initialize(NULL) : CKR_GENERAL_ERROR;

    CFMutableArrayRef devices = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    if (rv == CKR_OK) {
        rv = list_devices(f, devices);
        f->C_Finalize(NULL);
    }
    dlclose(library);
    CFDataRef data = rv == CKR_OK ? CFPropertyListCreateData(NULL, devices, kCFPropertyListBinaryFormat_v1_0, 0, NULL) : NULL;
    CFRelease(devices);
    if (!data) { fprintf(stderr, "Token inventory failed (0x%lx).\n", rv); return 2; }
    size_t length = CFDataGetLength(data);
    size_t written = fwrite(CFDataGetBytePtr(data), 1, length, stdout);
    CFRelease(data);
    return written == length ? 0 : 2;
}

int main(int argc, char **argv) {
    alarm(35);
    if (argc == 2 && !strcmp(argv[1], "--readers")) return readers();
    if (argc == 3 && !strcmp(argv[1], "--inventory")) return inventory(argv[2]);
    return 2;
}

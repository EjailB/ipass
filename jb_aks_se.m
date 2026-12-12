// jb_aks_se.m — Secure-Enclave key create + sign, the in-process trigger
// for the ACM-handle capture. Security.framework signs with an SE key by
// talking to AppleKeyStore over IOKit IN THIS PROCESS; jb_aks.c arms the
// DYLD_INTERPOSE hook, this file makes the key and signs, and the hook
// records (conn, handle) of the first real IOConnectCallMethod it sees.
//
// Objective-C on purpose: SecKeyCreateRandomKey/SecKeyCreateSignature and
// the keychain query need Foundation/Security. The rest of the probe is
// pure C in jb_aks.c.
//
// SE-key lifecycle is confined to this call: the key is deleted
// afterwards, nothing persists in the keychain.
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <string.h>
#include "jb_proto.h"

#define JB_SE_KEY_TAG "com.jb.alpha.aksprobe"

int jb_aks_se_trigger(void)
{
    jb_aks_arm();

    CFErrorRef cfErr = NULL;
    SecAccessControlRef acl = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault, kSecAttrAccessibleAfterFirstUnlock,
        0, &cfErr);
    if (!acl) {
        if (cfErr) CFRelease(cfErr);
        jb_aks_disarm();
        return jb_aks_capture_done();
    }

    NSData *tag = [NSData dataWithBytes:JB_SE_KEY_TAG
                                 length:strlen(JB_SE_KEY_TAG)];
    NSDictionary *attrs = @{
        (id)kSecAttrKeyType:       (id)kSecAttrKeyTypeECSECPrimeRandom,
        (id)kSecAttrKeySizeInBits: @256,
        (id)kSecAttrTokenID:       (id)kSecAttrTokenIDSecureEnclave,
        (id)kSecAttrAccessControl: (__bridge id)acl,
        (id)kSecPrivateKeyAttrs: @{
            (id)kSecAttrIsPermanent:    @YES,
            (id)kSecAttrApplicationTag: tag,
        },
    };
    cfErr = NULL;
    SecKeyRef privKey = SecKeyCreateRandomKey((__bridge CFDictionaryRef)attrs,
                                              &cfErr);
    CFRelease(acl);
    if (!privKey) {
        if (cfErr) CFRelease(cfErr);
        jb_aks_disarm();
        return jb_aks_capture_done();
    }

    const uint8_t msg[32] = {0xDE, 0xAD, 0xBE, 0xEF};
    CFDataRef msgRef = CFDataCreate(NULL, msg, sizeof(msg));
    cfErr = NULL;
    CFDataRef sig = SecKeyCreateSignature(
        privKey, kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
        msgRef, &cfErr);
    CFRelease(msgRef);
    CFRelease(privKey);
    if (sig) CFRelease(sig);
    else if (cfErr) CFRelease(cfErr);

    jb_aks_disarm();

    // delete the temporary key
    NSDictionary *delQ = @{
        (id)kSecClass:              (id)kSecClassKey,
        (id)kSecAttrApplicationTag: tag,
    };
    SecItemDelete((__bridge CFDictionaryRef)delQ);

    return jb_aks_capture_done();
}

#import "ChatlyKeys.h"
#import <Security/Security.h>

static NSString *const kService = @"chatly-sdk";
static const size_t kKeyBytes = 32;

@implementation ChatlyKeys

RCT_EXPORT_MODULE(ChatlyKeys)

/// One queue for all instances, so that two calls cannot both make a key.
static dispatch_queue_t Queue() {
  static dispatch_queue_t queue;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    queue = dispatch_queue_create("com.chatlysdk.keys", DISPATCH_QUEUE_SERIAL);
  });
  return queue;
}

static void Reject(RCTPromiseRejectBlock reject, NSString *what, long code) {
  reject(@"CHATLY_KEYS", [NSString stringWithFormat:@"%@ failed (%ld)", what, code], nil);
}

- (void)directory:(NSString *)name
          resolve:(RCTPromiseResolveBlock)resolve
           reject:(RCTPromiseRejectBlock)reject {
  dispatch_async(Queue(), ^{
    NSFileManager *files = NSFileManager.defaultManager;
    NSError *error = nil;
    NSURL *support = [files URLForDirectory:NSApplicationSupportDirectory
                                   inDomain:NSUserDomainMask
                          appropriateForURL:nil
                                     create:YES
                                      error:&error];
    NSURL *folder = [[support URLByAppendingPathComponent:@"chatly-sdk" isDirectory:YES]
        URLByAppendingPathComponent:name
                        isDirectory:YES];
    // Files in it get the same protection: readable once the phone was unlocked after it
    // started
    NSDictionary *attributes = @{
      NSFileProtectionKey : NSFileProtectionCompleteUntilFirstUserAuthentication
    };
    if (!support || ![files createDirectoryAtURL:folder
                     withIntermediateDirectories:YES
                                      attributes:attributes
                                           error:&error]) {
      return Reject(reject, @"Making the folder", error.code);
    }
    // An old state from a backup could reuse message keys
    if (![folder setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:&error]) {
      return Reject(reject, @"Leaving the folder out of backups", error.code);
    }
    resolve([folder URLByAppendingPathComponent:@"records" isDirectory:YES].path);
  });
}

- (void)loadKey:(NSString *)name
         create:(BOOL)create
        resolve:(RCTPromiseResolveBlock)resolve
         reject:(RCTPromiseRejectBlock)reject {
  dispatch_async(Queue(), ^{
    NSDictionary *item = @{
      (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
      (__bridge id)kSecAttrService : kService,
      (__bridge id)kSecAttrAccount : name,
      // On this phone only, not in iCloud
      (__bridge id)kSecAttrSynchronizable : @NO,
    };
    NSMutableDictionary *query = [item mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    CFTypeRef found = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &found);
    if (status == errSecSuccess) {
      NSData *key = CFBridgingRelease(found);
      return resolve([key base64EncodedStringWithOptions:0]);
    }
    // Anything else, such as a locked phone, does not mean that there is no key
    if (status != errSecItemNotFound) return Reject(reject, @"Reading the key", status);
    if (!create) return resolve([NSNull null]);

    NSMutableData *key = [NSMutableData dataWithLength:kKeyBytes];
    status = SecRandomCopyBytes(kSecRandomDefault, kKeyBytes, key.mutableBytes);
    if (status != errSecSuccess) return Reject(reject, @"Making a key", status);
    NSMutableDictionary *added = [item mutableCopy];
    added[(__bridge id)kSecValueData] = key;
    added[(__bridge id)kSecAttrAccessible] =
        (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    status = SecItemAdd((__bridge CFDictionaryRef)added, NULL);
    if (status != errSecSuccess) return Reject(reject, @"Saving the key", status);
    resolve([key base64EncodedStringWithOptions:0]);
    [key resetBytesInRange:NSMakeRange(0, key.length)];
  });
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params {
  return std::make_shared<facebook::react::NativeChatlyKeysSpecJSI>(params);
}

@end

#import <React/RCTBridgeModule.h>
#import <React/RCTEventEmitter.h>

@interface RCT_EXTERN_MODULE(RaspReactNative, RCTEventEmitter)

RCT_EXTERN_METHOD(startRasp : (NSDictionary *)config)

RCT_EXTERN_METHOD(verifyCertificatePin:(NSString *)host
                  pins:(NSArray *)pins
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)

@end

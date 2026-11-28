// Benign Objective-C test program for the decompiler's Obj-C readability
// (ROADMAP B8): message sends, class methods, a category, properties and a
// CFString literal. Built by corpus/build.sh on macOS only.
#import <Foundation/Foundation.h>

@interface Greeter : NSObject
@property (nonatomic, copy) NSString *name;
@property (nonatomic) NSInteger count;
+ (instancetype)greeterWithName:(NSString *)name;
- (NSString *)greetingForHour:(NSInteger)hour;
- (void)greetTimes:(NSInteger)n into:(NSMutableArray *)out;
@end

@implementation Greeter
+ (instancetype)greeterWithName:(NSString *)name {
    Greeter *g = [[Greeter alloc] init];
    g.name = name;
    return g;
}

- (NSString *)greetingForHour:(NSInteger)hour {
    self.count += 1;
    if (hour < 12) {
        return [NSString stringWithFormat:@"Good morning, %@", self.name];
    }
    return [NSString stringWithFormat:@"Good evening, %@", self.name];
}

- (void)greetTimes:(NSInteger)n into:(NSMutableArray *)out {
    for (NSInteger i = 0; i < n; i++) {
        [out addObject:[self greetingForHour:i * 3]];
    }
}
@end

@interface Greeter (Shouting)
- (NSString *)shout;
@end

@implementation Greeter (Shouting)
- (NSString *)shout {
    return [[self greetingForHour:9] uppercaseString];
}
@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        Greeter *g = [Greeter greeterWithName:@"Drishti"];
        NSMutableArray *lines = [NSMutableArray array];
        [g greetTimes:argc into:lines];
        if ([g respondsToSelector:@selector(shout)]) {
            [lines addObject:[g shout]];
        }
        NSLog(@"%@ (%ld)", lines, (long)g.count);
    }
    return 0;
}

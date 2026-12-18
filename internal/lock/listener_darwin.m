//go:build darwin && cgo

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdlib.h>

extern void gopassOnMacOSLockEvent(uint64_t handle, int code);

typedef struct {
    id sleepObserver;
    id resignObserver;
    id screenLockObserver;
} GopassMacLockContext;

void *gopassStartMacOSLockListener(uint64_t handle) {
    GopassMacLockContext *ctx = (GopassMacLockContext *)calloc(1, sizeof(GopassMacLockContext));
    if (ctx == NULL) {
        return NULL;
    }

    @autoreleasepool {
        NSNotificationCenter *wsCenter = [[NSWorkspace sharedWorkspace] notificationCenter];
        NSDistributedNotificationCenter *distCenter = [NSDistributedNotificationCenter defaultCenter];

        id sleepObs = [wsCenter addObserverForName:NSWorkspaceWillSleepNotification
                                            object:nil
                                             queue:nil
                                        usingBlock:^(NSNotification *note) {
                                            (void)note;
                                            gopassOnMacOSLockEvent(handle, 1);
                                        }];

        id resignObs = [wsCenter addObserverForName:NSWorkspaceSessionDidResignActiveNotification
                                             object:nil
                                              queue:nil
                                         usingBlock:^(NSNotification *note) {
                                             (void)note;
                                             gopassOnMacOSLockEvent(handle, 2);
                                         }];

        id lockObs = [distCenter addObserverForName:@"com.apple.screenIsLocked"
                                             object:nil
                                              queue:nil
                                         usingBlock:^(NSNotification *note) {
                                             (void)note;
                                             gopassOnMacOSLockEvent(handle, 2);
                                         }];

        ctx->sleepObserver = [sleepObs retain];
        ctx->resignObserver = [resignObs retain];
        ctx->screenLockObserver = [lockObs retain];
    }

    return (void *)ctx;
}

void gopassStopMacOSLockListener(void *raw) {
    if (raw == NULL) {
        return;
    }

    GopassMacLockContext *ctx = (GopassMacLockContext *)raw;

    @autoreleasepool {
        NSNotificationCenter *wsCenter = [[NSWorkspace sharedWorkspace] notificationCenter];
        NSDistributedNotificationCenter *distCenter = [NSDistributedNotificationCenter defaultCenter];

        if (ctx->sleepObserver != nil) {
            [wsCenter removeObserver:ctx->sleepObserver];
            [ctx->sleepObserver release];
            ctx->sleepObserver = nil;
        }

        if (ctx->resignObserver != nil) {
            [wsCenter removeObserver:ctx->resignObserver];
            [ctx->resignObserver release];
            ctx->resignObserver = nil;
        }

        if (ctx->screenLockObserver != nil) {
            [distCenter removeObserver:ctx->screenLockObserver];
            [ctx->screenLockObserver release];
            ctx->screenLockObserver = nil;
        }
    }

    free(ctx);
}

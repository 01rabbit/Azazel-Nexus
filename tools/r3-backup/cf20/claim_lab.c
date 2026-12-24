// Hosted image-only rehearsal. No raw open, ejection or write entry point.
#include <DiskArbitration/DiskArbitration.h>
#include <IOKit/IOKitLib.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

static volatile sig_atomic_t stopping;
static volatile sig_atomic_t start_claim;
static uint64_t pinned;
static int acquired, denied, stale;

static void request(int sig) {
    if (sig == SIGUSR1) start_claim = 1;
    else stopping = 1;
}

static uint64_t identity(DADiskRef disk) {
    io_service_t media = DADiskCopyIOMedia(disk);
    if (!media) return 0;
    uint64_t id = 0;
    kern_return_t result = IORegistryEntryGetRegistryEntryID(media, &id);
    IOObjectRelease(media);
    return result == KERN_SUCCESS ? id : 0;
}

static int match(DADiskRef disk) {
    DADiskRef parent = DADiskCopyWholeDisk(disk);
    if (!parent) return 0;
    uint64_t id = identity(parent);
    CFRelease(parent);
    return id == pinned;
}

static DADissenterRef busy(void) {
    return DADissenterCreate(NULL, kDAReturnBusy, CFSTR("Image rehearsal"));
}

static DADissenterRef veto(DADiskRef disk, void *ctx) {
    if (!match(disk)) return NULL;
    puts("VETO");
    return busy();
}

static DADissenterRef retain_claim(DADiskRef disk, void *ctx) {
    puts("RETAIN");
    return busy();
}

static void result(DADiskRef disk, DADissenterRef error, void *ctx) {
    if (error) denied = 1;
    else if (identity(disk) != pinned) stale = 1;
    else acquired = 1;
}

static void gone(DADiskRef disk, void *ctx) {
    if (CFEqual(disk, (DADiskRef)ctx)) stale = 1;
}

int main(int argc, char **argv) {
    if (argc != 3 || (strcmp(argv[1],"guard") && strcmp(argv[1],"probe"))) return 2;
    setbuf(stdout,NULL);
    signal(SIGTERM,request);
    signal(SIGUSR1,request);
    DASessionRef session = DASessionCreate(NULL);
    if (!session) return 2;
    DADiskRef disk = DADiskCreateFromBSDName(NULL,session,argv[2]);
    if (!disk) { fprintf(stderr,"no disk\n"); return 2; }
    CFDictionaryRef desc = DADiskCopyDescription(disk);
    if (!desc) { fprintf(stderr,"no description\n"); return 2; }
    CFTypeRef proto = CFDictionaryGetValue(desc,kDADiskDescriptionDeviceProtocolKey);
    CFTypeRef model = CFDictionaryGetValue(desc,kDADiskDescriptionDeviceModelKey);
    if (CFDictionaryGetValue(desc,kDADiskDescriptionMediaWholeKey) != kCFBooleanTrue)
        return 2;
    if (!(proto && CFEqual(proto,CFSTR("Disk Image"))) &&
        !(model && CFEqual(model,CFSTR("Disk Image")))) {
        fprintf(stderr,"unsupported virtual protocol/model\n");
        if (proto) CFShow(proto);
        if (model) CFShow(model);
        return 2;
    }
    CFRelease(desc);
    pinned = identity(disk);
    if (!pinned) { fprintf(stderr,"no registry identity\n"); return 2; }
    int probe = !strcmp(argv[1],"probe");
    if (!probe) DARegisterDiskMountApprovalCallback(session,NULL,veto,NULL);
    DARegisterDiskDisappearedCallback(session,NULL,gone,(void *)disk);
    DASessionScheduleWithRunLoop(session,CFRunLoopGetCurrent(),kCFRunLoopDefaultMode);
    if (probe) start_claim = 1;
    else puts("REGISTERED");
    int sent = 0, ready = 0;
    while (!stopping && !stale && !denied) {
        if (start_claim && !sent) {
            sent = 1;
            DADiskClaim(disk,kDADiskClaimOptionDefault,retain_claim,NULL,result,NULL);
        }
        CFRunLoopRunInMode(kCFRunLoopDefaultMode,0.1,true);
        if (stale || identity(disk) != pinned || (acquired && !DADiskIsClaimed(disk))) {
            stale = 1;
            break;
        }
        if (acquired && !ready) {
            puts("CLAIMED");
            ready = 1;
            if (probe) break;
        }
    }
    if (acquired && !stale) DADiskUnclaim(disk);
    DASessionUnscheduleFromRunLoop(session,CFRunLoopGetCurrent(),kCFRunLoopDefaultMode);
    CFRelease(disk);
    CFRelease(session);
    if (stale) return 4;
    if (denied) { puts("DENIED"); return 3; }
    return ready ? 0 : 5;
}

#include <DiskArbitration/DiskArbitration.h>
#include <stdio.h>
#include <string.h>

// Foreground only. No device opens, mount requests, persistence or identifier logs.
static DADissenterRef approve(DADiskRef disk, void *context) {
    CFDictionaryRef d = DADiskCopyDescription(disk);
    CFTypeRef id = d ? CFDictionaryGetValue(d, kDADiskDescriptionVolumeUUIDKey) : NULL;
    int match = id && CFGetTypeID(id) == CFUUIDGetTypeID() && CFEqual(id, context);
    if (d) CFRelease(d);
    if (!match) return NULL;
    DADissenterRef refusal = DADissenterCreate(NULL, kDAReturnNotPermitted,
                                               CFSTR("Selected volume held offline"));
    puts(refusal ? "VETO" : "ERROR");
    return refusal;
}

int main(void) {
    char line[40];
    setbuf(stdout, NULL);
    if (!fgets(line, sizeof line, stdin)) return 2;
    line[strcspn(line, "\r\n")] = 0;
    if (strlen(line) != 36) return 2;
    int nonzero = 0;
    for (int i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (line[i] != '-') return 2;
        } else {
            if (!strchr("0123456789abcdefABCDEF", line[i])) return 2;
            nonzero |= line[i] != '0';
        }
    }
    if (!nonzero) return 2;
    CFStringRef s = CFStringCreateWithCString(NULL, line, kCFStringEncodingASCII);
    if (!s) return 2;
    CFUUIDRef target = CFUUIDCreateFromString(NULL, s);
    CFRelease(s);
    DASessionRef session = DASessionCreate(NULL);
    if (!session || !target) return 3;
    DARegisterDiskMountApprovalCallback(session, NULL, approve, (void *)target);
    DASessionScheduleWithRunLoop(session, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
    puts("REGISTERED");
    CFRunLoopRun();
    return 4;
}

// Non-writing Disk Arbitration observer. No disk opens, mounts or persistent changes.
#include <DiskArbitration/DiskArbitration.h>
#include <IOKit/IOKitLib.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mount.h>

typedef struct {
    char serial[256];
    int64_t vendor, product, location;
} Key;
static Key target;
static uint64_t original;
static int invalid, held, pending;
static volatile sig_atomic_t request, stop, heartbeat;

static void signal_handler(int sig) {
    if (sig == SIGUSR1) request = 1;
    else if (sig == SIGUSR2) heartbeat = 1;
    else stop = 1;
}

static int number(io_service_t usb, CFStringRef name, int64_t *out) {
    CFTypeRef v = IORegistryEntryCreateCFProperty(usb,name,NULL,0);
    if (!v) return 0;
    int ok = CFGetTypeID(v)==CFNumberGetTypeID() &&
             CFNumberGetValue(v,kCFNumberSInt64Type,out) && *out;
    CFRelease(v);
    return ok;
}

static int read_key(DADiskRef disk, Key *k, uint64_t *entry) {
    io_service_t obj = DADiskCopyIOMedia(disk);
    if (!obj) return 0;
    int ok = IORegistryEntryGetRegistryEntryID(obj,entry)==KERN_SUCCESS && *entry;
    while (ok && !IOObjectConformsTo(obj,"IOUSBHostDevice")) {
        io_service_t parent = IO_OBJECT_NULL;
        ok = IORegistryEntryGetParentEntry(obj,kIOServicePlane,&parent)==KERN_SUCCESS && parent;
        IOObjectRelease(obj);
        obj = parent;
    }
    if (!obj) return 0;
    CFTypeRef sn = IORegistryEntryCreateCFProperty(obj,CFSTR("USB Serial Number"),NULL,0);
    ok = ok && sn && CFGetTypeID(sn)==CFStringGetTypeID() &&
        CFStringGetCString(sn,k->serial,sizeof k->serial,kCFStringEncodingUTF8) &&
        k->serial[0] && CFStringGetLength(sn)==(CFIndex)strlen(k->serial) &&
        number(obj,CFSTR("idVendor"),&k->vendor) &&
        number(obj,CFSTR("idProduct"),&k->product) &&
        number(obj,CFSTR("locationID"),&k->location);
    if (sn) CFRelease(sn);
    IOObjectRelease(obj);
    return ok;
}

enum Decision { OTHER, DENY, REVOKE };
static enum Decision decide(const Key *k, uint64_t entry, int known) {
    if (!known || !entry) return REVOKE;
    if (strcmp(k->serial,target.serial) || k->vendor!=target.vendor || k->product!=target.product)
        return entry==original || k->location==target.location ? REVOKE : OTHER;
    return k->location==target.location && entry==original ? DENY : REVOKE;
}

static void invalidate_session(void) {
    if (!invalid) puts("REVOKED");
    invalid = 1;
}

static DADissenterRef refuse(void) {
    return DADissenterCreate(NULL,kDAReturnBusy,CFSTR("Offline media guard"));
}

static DADissenterRef approve(DADiskRef disk, void *ctx) {
    DADiskRef whole = DADiskCopyWholeDisk(disk);
    CFDictionaryRef d = DADiskCopyDescription(whole ? whole : disk);
    CFTypeRef proto = d ? CFDictionaryGetValue(d,kDADiskDescriptionDeviceProtocolKey) : NULL;
    Key k = {0};
    uint64_t id = 0;
    int known = whole && read_key(whole,&k,&id);
    int usb = proto && CFEqual(proto,CFSTR("USB"));
    if (whole) CFRelease(whole);
    if (d) CFRelease(d);
    if (!known && !usb && id!=original) return NULL;
    enum Decision action = decide(&k,id,known);
    if (action==OTHER) return NULL;
    if (action==REVOKE) {
        puts(known ? "IDENTITY-CHANGED" : "USB-IDENTITY-UNAVAILABLE");
        invalidate_session();
    }
    puts("VETO");
    return refuse();
}

static DADissenterRef retain(DADiskRef disk, void *ctx) {
    puts("RETAIN");
    return refuse();
}

static void claimed(DADiskRef disk, DADissenterRef error, void *ctx) {
    if (error || !CFEqual(disk,ctx)) invalidate_session();
    else held = 1;
}

static void disappeared(DADiskRef disk, void *ctx) {
    if (CFEqual(disk,ctx)) invalidate_session();
}

// stdin: private regular file with serial, vendor, product, location in
// that order, LF terminated. Numeric fields use unsigned decimal.
static int inventory(FILE *fp, const Key *actual) {
    struct stat st;
    if (fstat(fileno(fp),&st) || !S_ISREG(st.st_mode) || st.st_uid!=geteuid() ||
        (st.st_mode & 07777)!=0600 || st.st_nlink!=1 || st.st_size<=0 || st.st_size>512)
        return 0;
    char expected[513], supplied[513];
    if (strpbrk(actual->serial,"\r\n") || !actual->serial[0]) return 0;
    int n=snprintf(expected,sizeof expected,"%s\n%lld\n%lld\n%lld\n",actual->serial,
                   (long long)actual->vendor,(long long)actual->product,
                   (long long)actual->location);
    return n>0 && (size_t)n<sizeof expected && n==st.st_size &&
        fread(supplied,1,sizeof supplied,fp)==(size_t)n && feof(fp) && !ferror(fp) &&
        !memcmp(expected,supplied,n);
}

static int test(void) {
    target=(Key){"fixture",1,2,3};
    original=10;
    Key k=target;
    if (decide(&k,10,1)!=DENY || decide(&k,11,1)!=REVOKE ||
        decide(&k,10,0)!=REVOKE || decide(&k,0,1)!=REVOKE) return 1;
    k.location++;
    if (decide(&k,11,1)!=REVOKE) return 1;
    k.serial[0]='z';
    if (decide(&k,11,1)!=OTHER || decide(&k,10,1)!=REVOKE) return 1;
    k.location--;
    if (decide(&k,11,1)!=REVOKE) return 1;
    char fixture[] = "private-pin.XXXXXX";
    int fd = mkstemp(fixture);
    if (fd<0) return 1;
    FILE *fp = fdopen(fd,"w+");
    if (!fp || fchmod(fd,0600)) return 1;
    fputs("fixture\n1\n2\n3\n",fp);
    rewind(fp);
    if (!inventory(fp,&target)) return 1;
    rewind(fp);
    if (inventory(fp,&k)) return 1;
    rewind(fp);
    if (fchmod(fileno(fp),0644) || inventory(fp,&target)) return 1;
    fclose(fp);
    if (unlink(fixture)) return 1;
    puts("PRIVATE-PIN-PASS");
    puts("USB-POLICY-PASS");
    return 0;
}

int main(int argc,char **argv) {
    if (argc==2 && !strcmp(argv[1],"test")) return test();
    if (argc!=3 || strcmp(argv[1],"observe") || strncmp(argv[2],"/dev/disk",9) ||
        !argv[2][9] || strspn(argv[2]+9,"0123456789")!=strlen(argv[2]+9)) return 2;
    DASessionRef session=DASessionCreate(NULL);
    if (!session) return 2;
    DADiskRef disk=DADiskCreateFromBSDName(NULL,session,argv[2]);
    if (!disk) return 2;
    CFDictionaryRef d=DADiskCopyDescription(disk);
    if (!d) return 2;
    CFTypeRef proto=CFDictionaryGetValue(d,kDADiskDescriptionDeviceProtocolKey);
    if (!proto || !CFEqual(proto,CFSTR("USB")) ||
        CFDictionaryGetValue(d,kDADiskDescriptionMediaWholeKey)!=kCFBooleanTrue ||
        CFDictionaryGetValue(d,kDADiskDescriptionDeviceInternalKey)!=kCFBooleanFalse ||
        !read_key(disk,&target,&original)) return 2;
    CFRelease(d);
    if (!inventory(stdin,&target)) { fprintf(stderr,"PIN-REJECTED\n"); return 2; }
    setbuf(stdout,NULL);
    signal(SIGUSR1,signal_handler);
    signal(SIGUSR2,signal_handler);
    signal(SIGTERM,signal_handler);
    signal(SIGINT,signal_handler);
    DARegisterDiskMountApprovalCallback(session,NULL,approve,NULL);
    DARegisterDiskDisappearedCallback(session,NULL,disappeared,(void *)disk);
    DASessionScheduleWithRunLoop(session,CFRunLoopGetCurrent(),kCFRunLoopDefaultMode);
    puts("REGISTERED");
    int announced=0;
    while (!stop) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode,held ? 0.005 : 0.1,true);

        if (invalid) continue; // keep veto live, never reacquire
        Key k={0};
        uint64_t id=0;
        if (!read_key(disk,&k,&id) || decide(&k,id,1)!=DENY ||
            (held && !DADiskIsClaimed(disk))) { invalidate_session(); continue; }
        if (request && !pending) {
            pending=1;
            DADiskClaim(disk,kDADiskClaimOptionDefault,retain,NULL,claimed,(void *)disk);
        }
        if (held && heartbeat) {
            heartbeat=0;
            struct statfs *mounts=NULL;
            int count=getmntinfo(&mounts,MNT_NOWAIT);
            if (count<=0) { invalidate_session(); continue; }
            size_t n=strlen(argv[2]);
            for (int i=0;i<count;i++) {
                const char *dev=mounts[i].f_mntfromname;
                if (!strncmp(dev,argv[2],n) && (!dev[n] || dev[n]=='s')) invalidate_session();
            }
            if (!invalid) printf("LIVE %llu\n",(unsigned long long)original);
        }
        if (held && !announced) { puts("CLAIMED"); announced=1; }
    }
    if (held && !invalid) DADiskUnclaim(disk);
    DASessionUnscheduleFromRunLoop(session,CFRunLoopGetCurrent(),kCFRunLoopDefaultMode);
    CFRelease(disk);
    CFRelease(session);
    return invalid ? 4 : 0;
}

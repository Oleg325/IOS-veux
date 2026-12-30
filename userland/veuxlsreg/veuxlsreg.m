#import <Foundation/Foundation.h>
#import <CoreServices/CoreServices.h>
#import <objc/message.h>
#include <mach-o/loader.h>
#include <mach-o/fat.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>

static NSDictionary *read_entitlements_from_bundle(NSString *bundlePath, NSDictionary *info) {
    NSString *exec = info[@"CFBundleExecutable"];
    if (!exec) return nil;
    NSString *path = [bundlePath stringByAppendingPathComponent:exec];
    FILE *f = fopen(path.UTF8String, "rb");
    if (!f) return nil;
    uint32_t magic = 0;
    if (fread(&magic, 4, 1, f) != 1) { fclose(f); return nil; }
    uint64_t sliceOff = 0;
    if (magic == FAT_CIGAM || magic == FAT_MAGIC) {
        uint32_t nfat = 0;
        fread(&nfat, 4, 1, f);
        nfat = (magic == FAT_CIGAM) ? ntohl(nfat) : nfat;
        for (uint32_t i = 0; i < nfat; i++) {
            struct fat_arch fa;
            fread(&fa, sizeof(fa), 1, f);
            uint32_t cputype = (magic == FAT_CIGAM) ? ntohl(fa.cputype) : fa.cputype;
            uint32_t off = (magic == FAT_CIGAM) ? ntohl(fa.offset) : fa.offset;
            if (cputype == CPU_TYPE_ARM64) { sliceOff = off; break; }
        }
        fseeko(f, sliceOff, SEEK_SET);
        fread(&magic, 4, 1, f);
    }
    if (magic != MH_MAGIC_64) { fclose(f); return nil; }
    struct mach_header_64 mh;
    fseeko(f, sliceOff, SEEK_SET);
    if (fread(&mh, sizeof(mh), 1, f) != 1) { fclose(f); return nil; }
    uint32_t csOff = 0, csSize = 0;
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        struct load_command lc;
        long pos = ftell(f);
        if (fread(&lc, sizeof(lc), 1, f) != 1) break;
        if (lc.cmd == LC_CODE_SIGNATURE) {
            struct linkedit_data_command ldc;
            fseeko(f, pos, SEEK_SET);
            if (fread(&ldc, sizeof(ldc), 1, f) == 1) {
                csOff = ldc.dataoff;
                csSize = ldc.datasize;
            }
            break;
        }
        fseeko(f, pos + lc.cmdsize, SEEK_SET);
    }
    if (!csOff || !csSize) { fclose(f); return nil; }
    fseeko(f, sliceOff + csOff, SEEK_SET);
    uint8_t *buf = malloc(csSize);
    if (!buf || fread(buf, csSize, 1, f) != 1) { free(buf); fclose(f); return nil; }
    fclose(f);
    NSDictionary *result = nil;
    if (csSize >= 12) {
        uint32_t sm = ntohl(*(uint32_t *)buf);
        uint32_t cnt = ntohl(*(uint32_t *)(buf + 8));
        if (sm == 0xfade0cc0) {
            for (uint32_t i = 0; i < cnt && 12 + (i+1)*8 <= csSize; i++) {
                uint32_t type = ntohl(*(uint32_t *)(buf + 12 + i*8));
                uint32_t off = ntohl(*(uint32_t *)(buf + 12 + i*8 + 4));
                if (type == 5 && off + 8 <= csSize) {
                    uint32_t em = ntohl(*(uint32_t *)(buf + off));
                    uint32_t elen = ntohl(*(uint32_t *)(buf + off + 4));
                    if (em == 0xfade7171 && off + elen <= csSize && elen > 8) {
                        NSData *d = [NSData dataWithBytes:(buf + off + 8) length:(elen - 8)];
                        result = [NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:nil];
                        break;
                    }
                }
            }
        }
    }
    free(buf);
    return [result isKindOfClass:[NSDictionary class]] ? result : nil;
}

static NSDictionary *build_group_map(NSDictionary *ent, NSDictionary *agMap) {
    NSArray *groups = ent[@"com.apple.security.application-groups"];
    if (![groups isKindOfClass:[NSArray class]] || [groups count] == 0) return nil;
    NSMutableDictionary *gc = [NSMutableDictionary dictionary];
    for (id g in groups) {
        if ([g isKindOfClass:[NSString class]] && agMap[g]) {
            gc[g] = agMap[g];
        }
    }
    return [gc count] ? gc : nil;
}

static NSMutableDictionary *make_plugin_dict(NSString *appexPath, NSString *parentId, NSDictionary *pkMap, NSDictionary *agMap) {
    NSDictionary *orig = [NSDictionary dictionaryWithContentsOfFile:[appexPath stringByAppendingPathComponent:@"Info.plist"]];
    if (!orig) return nil;
    NSString *bid = orig[@"CFBundleIdentifier"];
    if (!bid) return nil;
    NSMutableDictionary *d = [orig mutableCopy];
    d[@"ApplicationType"] = @"PluginKitPlugin";
    d[@"Path"] = appexPath;
    d[@"BundleIdentifier"] = bid;
    d[@"PluginIdentifier"] = bid;
    if (parentId) d[@"PluginOwnerBundleIdentifier"] = parentId;
    d[@"SignerIdentity"] = @"Apple iPhone OS Application Signing";
    d[@"CodeInfoIdentifier"] = bid;
    NSDictionary *ent = read_entitlements_from_bundle(appexPath, orig);
    if (ent) {
        d[@"Entitlements"] = ent;
        NSDictionary *gc = build_group_map(ent, agMap);
        if (gc) d[@"GroupContainers"] = gc;
    }
    NSString *cp = pkMap[bid];
    if (cp) {
        d[@"Container"] = cp;
        d[@"IsContainerized"] = @YES;
        d[@"EnvironmentVariables"] = @{
            @"HOME": cp,
            @"CFFIXED_USER_HOME": cp,
            @"TMPDIR": [cp stringByAppendingPathComponent:@"tmp"]
        };
    }
    return d;
}

static void collect_plugins(NSString *bundlePath, NSString *parentId, NSDictionary *pkMap, NSDictionary *agMap, NSMutableDictionary *out) {
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSString *sub in @[@"PlugIns", @"Extensions"]) {
        NSString *pdir = [bundlePath stringByAppendingPathComponent:sub];
        for (NSString *name in [fm contentsOfDirectoryAtPath:pdir error:nil] ?: @[]) {
            if (![name hasSuffix:@".appex"]) continue;
            NSString *pp = [pdir stringByAppendingPathComponent:name];
            NSDictionary *pd = make_plugin_dict(pp, parentId, pkMap, agMap);
            if (pd && pd[@"CFBundleIdentifier"]) out[pd[@"CFBundleIdentifier"]] = pd;
        }
    }
}

static NSDictionary *build_app_dict(NSString *ap, NSDictionary *appMap, NSDictionary *pkMap, NSDictionary *agMap, NSDictionary *plugins, BOOL forceHidden) {
    NSDictionary *orig = [NSDictionary dictionaryWithContentsOfFile:[ap stringByAppendingPathComponent:@"Info.plist"]];
    if (!orig) return nil;
    NSString *bid = orig[@"CFBundleIdentifier"];
    if (!bid) return nil;
    NSMutableDictionary *d = [orig mutableCopy];
    d[@"ApplicationType"] = @"System";
    d[@"Path"] = ap;
    d[@"BundleIdentifier"] = bid;
    d[@"CodeInfoIdentifier"] = bid;
    d[@"SignerIdentity"] = @"Apple iPhone OS Application Signing";
    if (forceHidden) d[@"SBAppTags"] = @[@"hidden"];
    NSDictionary *ent = read_entitlements_from_bundle(ap, orig);
    if (ent) {
        d[@"Entitlements"] = ent;
        NSDictionary *gc = build_group_map(ent, agMap);
        if (gc) d[@"GroupContainers"] = gc;
    }
    NSString *cp = appMap[bid];
    if (cp) {
        d[@"Container"] = cp;
        d[@"IsContainerized"] = @YES;
        d[@"EnvironmentVariables"] = @{
            @"HOME": cp,
            @"CFFIXED_USER_HOME": cp,
            @"TMPDIR": [cp stringByAppendingPathComponent:@"tmp"]
        };
    }
    if (plugins && [plugins count] > 0) d[@"_LSBundlePlugins"] = plugins;
    return d;
}

static NSDictionary *scan_containers(NSString *base) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableDictionary *map = [NSMutableDictionary dictionary];
    for (NSString *u in [fm contentsOfDirectoryAtPath:base error:nil] ?: @[]) {
        NSString *mp = [NSString stringWithFormat:@"%@/%@/.com.apple.mobile_container_manager.metadata.plist", base, u];
        NSDictionary *md = [NSDictionary dictionaryWithContentsOfFile:mp];
        NSString *mid = md[@"MCMMetadataIdentifier"];
        if (mid) map[mid] = [base stringByAppendingPathComponent:u];
    }
    return map;
}

static void check_bid(NSString *bid) {
    Class appCls = NSClassFromString(@"LSApplicationRecord");
    Class pxCls = NSClassFromString(@"LSApplicationProxy");
    id rec = ((id(*)(id,SEL,id,BOOL,NSError**))objc_msgSend)([appCls alloc], NSSelectorFromString(@"initWithBundleIdentifier:allowPlaceholder:error:"), bid, NO, nil);
    id px = ((id(*)(id,SEL,id))objc_msgSend)(pxCls, NSSelectorFromString(@"applicationProxyForIdentifier:"), bid);
    id ent = [rec valueForKey:@"entitlements"];
    NSDictionary *ed = [ent respondsToSelector:@selector(_expensiveDictionaryRepresentation)] ? [ent valueForKey:@"_expensiveDictionaryRepresentation"] : nil;
    printf("CHECK %s: cont=%d data=%s gc=%lu env=%lu ent=%s(%lu) exts=%lu\n",
        bid.UTF8String,
        [[rec valueForKey:@"isContainerized"] boolValue],
        [rec valueForKey:@"dataContainerURL"] ? "YES" : "NIL",
        (unsigned long)[[px valueForKey:@"groupContainerURLs"] count],
        (unsigned long)[[px valueForKey:@"environmentVariables"] count],
        ent ? object_getClassName(ent) : "nil",
        (unsigned long)[ed count],
        (unsigned long)[[rec valueForKey:@"applicationExtensionRecords"] count]);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        setvbuf(stdout, NULL, _IONBF, 0);
        NSString *mode = (argc > 1) ? [NSString stringWithUTF8String:argv[1]] : @"test";
        NSFileManager *fm = [NSFileManager defaultManager];
        NSDictionary *pkMap = scan_containers(@"/private/var/mobile/Containers/Data/PluginKitPlugin");
        NSDictionary *appMap = scan_containers(@"/private/var/mobile/Containers/Data/Application");
        NSDictionary *agMap = scan_containers(@"/private/var/mobile/Containers/Shared/AppGroup");
        Class wsCls = NSClassFromString(@"LSApplicationWorkspace");
        id ws = ((id(*)(id,SEL))objc_msgSend)(wsCls, NSSelectorFromString(@"defaultWorkspace"));
        SEL regSel = NSSelectorFromString(@"registerApplicationDictionary:");

        if ([mode isEqualToString:@"test"]) {
            NSString *ap = @"/Applications/MobileSafari.app";
            NSMutableDictionary *plugins = [NSMutableDictionary dictionary];
            collect_plugins(ap, @"com.apple.mobilesafari", pkMap, agMap, plugins);
            NSDictionary *d = build_app_dict(ap, appMap, pkMap, agMap, plugins, NO);
            printf("Safari dict keys: cont=%d data=%s env=%lu ent=%lu plugins=%lu\n",
                [d[@"IsContainerized"] boolValue],
                d[@"Container"] ? [d[@"Container"] UTF8String] : "NIL",
                (unsigned long)[d[@"EnvironmentVariables"] count],
                (unsigned long)[d[@"Entitlements"] count],
                (unsigned long)[plugins count]);
            BOOL ok = ((BOOL(*)(id,SEL,id))objc_msgSend)(ws, regSel, d);
            printf("Safari register ok=%d\n", ok);
            check_bid(@"com.apple.mobilesafari");

            // Also test PaperBoard + posters!
            NSString *pbp = @"/Applications/PaperBoard.app";
            NSMutableDictionary *pplug = [NSMutableDictionary dictionary];
            collect_plugins(pbp, @"com.apple.PaperBoard", pkMap, agMap, pplug);
            for (NSString *pp in @[
                @"/System/Library/PrivateFrameworks/WallpaperKit.framework/PlugIns/CollectionsPoster.appex",
                @"/System/Library/PrivateFrameworks/EmojiPoster.framework/PlugIns/EmojiPosterExtension.appex",
                @"/System/Library/PrivateFrameworks/GradientPoster.framework/PlugIns/GradientPosterExtension.appex",
                @"/System/Library/PrivateFrameworks/PridePoster.framework/PlugIns/PridePosterExtension.appex",
                @"/System/Library/PrivateFrameworks/UnityPoster.framework/PlugIns/UnityPosterExtension.appex",
                @"/System/Library/PrivateFrameworks/WatchFacesWallpaperSupport.framework/PlugIns/ExtragalacticPoster.appex",
                @"/System/Library/PrivateFrameworks/PhotosUIPrivate.framework/PlugIns/PhotosPosterProvider.appex",
            ]) {
                NSDictionary *pd = make_plugin_dict(pp, @"com.apple.PaperBoard", pkMap, agMap);
                if (pd && pd[@"CFBundleIdentifier"]) pplug[pd[@"CFBundleIdentifier"]] = pd;
            }
            BOOL pok = ((BOOL(*)(id,SEL,id))objc_msgSend)(ws, regSel, build_app_dict(pbp, appMap, pkMap, agMap, pplug, YES));
            printf("PaperBoard ok=%d plugins=%lu\n", pok, (unsigned long)[pplug count]);
            Class aerCls = NSClassFromString(@"LSApplicationExtensionRecord");
            id cp = ((id(*)(id,SEL,id,NSError**))objc_msgSend)([aerCls alloc], NSSelectorFromString(@"initWithBundleIdentifier:error:"), @"com.apple.WallpaperKit.CollectionsPoster", nil);
            id cpent = [cp valueForKey:@"entitlements"];
            NSDictionary *cped = [cpent respondsToSelector:@selector(_expensiveDictionaryRepresentation)] ? [cpent valueForKey:@"_expensiveDictionaryRepresentation"] : nil;
            printf("CHECK CollectionsPoster: data=%s ent=%s(%lu) posterkit=%s\n",
                [cp valueForKey:@"dataContainerURL"] ? "YES" : "NIL",
                cpent ? object_getClassName(cpent) : "nil",
                (unsigned long)[cped count],
                cped[@"com.apple.posterkit.provider"] ? [[cped[@"com.apple.posterkit.provider"] description] UTF8String] : "nil");
        } else if ([mode isEqualToString:@"batch"]) {
            int start = atoi(argv[2]), count = atoi(argv[3]);
            NSArray *apps = [[fm contentsOfDirectoryAtPath:@"/Applications" error:nil] sortedArrayUsingSelector:@selector(compare:)];
            int idx = 0, done = 0;
            Class appCls = NSClassFromString(@"LSApplicationRecord");
            for (NSString *appName in apps) {
                if (![appName hasSuffix:@".app"]) continue;
                int curIdx = idx++;
                if (curIdx < start || curIdx >= start + count) continue;
                NSString *ap = [@"/Applications" stringByAppendingPathComponent:appName];
                NSDictionary *orig = [NSDictionary dictionaryWithContentsOfFile:[ap stringByAppendingPathComponent:@"Info.plist"]];
                NSString *bid = orig[@"CFBundleIdentifier"];
                if (!bid || [bid isEqualToString:@"com.apple.PaperBoard"]) continue;
                NSMutableDictionary *plugins = [NSMutableDictionary dictionary];
                collect_plugins(ap, bid, pkMap, agMap, plugins);
                BOOL need = ([plugins count] > 0);
                if (!need) {
                    id cur = ((id(*)(id,SEL,id,BOOL,NSError**))objc_msgSend)([appCls alloc], NSSelectorFromString(@"initWithBundleIdentifier:allowPlaceholder:error:"), bid, NO, nil);
                    if (cur) {
                        id ent = [cur valueForKey:@"entitlements"];
                        if (ent && strcmp(object_getClassName(ent), "_LSEmptyPropertyList") == 0) need = YES;
                    }
                }
                if (!need) continue;
                NSDictionary *d = build_app_dict(ap, appMap, pkMap, agMap, plugins, NO);
                BOOL ok = ((BOOL(*)(id,SEL,id))objc_msgSend)(ws, regSel, d);
                printf("[%d] %s ok=%d pl=%lu\n", curIdx, bid.UTF8String, ok, (unsigned long)[plugins count]);
                done++;
            }
            printf("BATCH %d..%d done=%d totalApps=%lu\n", start, start+count-1, done, (unsigned long)idx);
        } else if ([mode isEqualToString:@"aegir"]) {
            NSString *ap = @"/System/Library/CoreServices/AegirProxyApp.app";
            NSMutableDictionary *plugins = [NSMutableDictionary dictionary];
            collect_plugins(ap, @"com.apple.NanoUniverse.AegirProxyApp", pkMap, agMap, plugins);
            BOOL ok = ((BOOL(*)(id,SEL,id))objc_msgSend)(ws, regSel, build_app_dict(ap, appMap, pkMap, agMap, plugins, YES));
            printf("AegirProxyApp ok=%d plugins=%lu\n", ok, (unsigned long)[plugins count]);
            check_bid(@"com.apple.NanoUniverse.AegirProxyApp");
        } else if ([mode isEqualToString:@"verify"]) {
            for (NSString *bid in @[@"com.apple.mobilesafari", @"com.apple.mobilecal", @"com.apple.weather", @"com.apple.MobileSMS", @"com.apple.mobilenotes", @"com.apple.mobileslideshow", @"com.apple.Maps", @"com.apple.PosterBoard"]) {
                check_bid(bid);
            }
            Class aerCls = NSClassFromString(@"LSApplicationExtensionRecord");
            id en = ((id(*)(id,SEL,unsigned long long))objc_msgSend)(aerCls, NSSelectorFromString(@"enumeratorWithOptions:"), 0);
            int tot = 0, post = 0, widg = 0, postEnt = 0;
            for (id r in en) {
                tot++;
                id ep = [r valueForKey:@"extensionPointRecord"];
                NSString *epid = ep ? [ep valueForKey:@"identifier"] : nil;
                if (epid && [epid containsString:@"poster"]) {
                    post++;
                    id pe = [r valueForKey:@"entitlements"];
                    if (pe && strcmp(object_getClassName(pe), "_LSEmptyPropertyList") != 0) postEnt++;
                } else if (epid && [epid containsString:@"widgetkit"]) {
                    widg++;
                }
            }
            printf("VERIFY TOTAL_AER=%d POSTERS=%d (withEnt=%d) WIDGETS=%d\n", tot, post, postEnt, widg);
        }
    }
    return 0;
}

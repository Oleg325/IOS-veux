#!/bin/bash
# Builds veuxlsreg for iOS 16 arm64 with an iPhoneOS SDK (SDK=..., never committed).
# Signed ad hoc with ls.entitlements via ipsw when available.
set -e
cd "$(dirname "$0")"
SDK=${SDK:-$HOME/ios-veux/sdk/iPhoneOS16.5.sdk}
mkdir -p out
clang -target arm64-apple-ios16.0 -isysroot "$SDK" -fuse-ld=lld -O2 -fobjc-arc \
	-framework Foundation -framework MobileCoreServices -Wl,-adhoc_codesign \
	-o out/veuxlsreg veuxlsreg.m
if command -v ipsw >/dev/null; then
	ipsw macho sign --ad-hoc --id com.veux.veuxlsreg --ent ls.entitlements \
		--output out/veuxlsreg.s out/veuxlsreg </dev/null >/dev/null
	mv out/veuxlsreg.s out/veuxlsreg
fi
echo out/veuxlsreg

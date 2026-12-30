# veuxlsreg

Registers system apps, PlugInKit extensions, and framework-hosted poster extensions into `lsd`
via `-[LSApplicationWorkspace registerApplicationDictionary:]` while preserving each bundle's
real embedded Mach-O entitlements (`LC_CODE_SIGNATURE` `CSSLOT_ENTITLEMENTS`), data container,
`EnvironmentVariables` (`HOME`, `CFFIXED_USER_HOME`, `TMPDIR`), `IsContainerized`, and mapped
`GroupContainers`.

Requires `enforce_xpc_cache_code_signing = false` in
`/System/Library/FeatureFlags/Domain/ExtensionKit.plist` (applied by `tools/veux-root-tweaks.py`)
so `installd` creates the `PluginKitPlugin` containers first.

Unlike `registerPlugin:`, `registerApplicationDictionary:` completes without triggering
`installd`'s full enumeration scan.

## Usage (on device via `veuxsh`)

```sh
veuxlsreg test             # MobileSafari + PaperBoard (LegacyPoster + 7 framework posters)
veuxlsreg aegir            # AegirProxyApp (forced hidden via SBAppTags) + AegirPoster
veuxlsreg batch 0 30       # /Applications/*.app slice (run in ~30-app batches under 30 s timeouts)
veuxlsreg verify           # Print container/entitlement status and AER/poster/widget counts
```

Notes:
- Keep `AegirProxyApp` and `PaperBoard` marked `SBAppTags = ["hidden"]` so no extra Home Screen
  icon (Astronomy) appears.
- Framework-hosted poster `.appex` bundles are registered under `PaperBoard.app`'s
  `_LSBundlePlugins` because `lsd` rejects registering them under `.framework` parents.

# Release Notes

All notable changes to this project are automatically documented in this file from Conventional Commits.

- - -
## [v0.5.0](https://github.com/dustedcodes/go-pkg/compare/bf32db2f8dc19306f4fcaf182fca2e44922410b1..v0.5.0) - 2026-12-24
#### Features
- (**chain**) add When and ExceptPaths conditional middleware helpers - ([6ecc68d](https://github.com/dustedcodes/go-pkg/commit/6ecc68d54b61d5ad1a3f5f46d4e87b95b98d1452)) - Dustin Moris Gorski

- - -

## [v0.4.0](https://github.com/dustedcodes/go-pkg/compare/f607e17519cb142232b5a3913fd0a976f64e19f6..v0.4.0) - 2026-12-17
#### Features
- add http/conditional and security/digest packages - ([330d1b4](https://github.com/dustedcodes/go-pkg/commit/330d1b48c907b1f7e784477878646836320d9cb2)) - Dustin Moris Gorski
#### Documentation
- add banner image to README - ([ef66797](https://github.com/dustedcodes/go-pkg/commit/ef66797ae430247e6ffdbf5431ecd9d641e4c3b1)) - Dustin Moris Gorski

- - -

## [v0.3.0](https://github.com/dustedcodes/go-pkg/compare/c13aa264f5e9a9fff6dee3138eaf665adc3a4357..v0.3.0) - 2026-12-15
#### Features
- (**proxy**) add StripHeaders middleware - ([346e62f](https://github.com/dustedcodes/go-pkg/commit/346e62f32c56bbd5855ae57a42a8cff88b4a4a8c)) - Dustin Moris Gorski
#### Documentation
- (**proxy**) correct StripHeaders proxy guidance and pin zero-alloc pass-through - ([8531237](https://github.com/dustedcodes/go-pkg/commit/8531237fe13e60143a17ce6e646f0e510d716a5c)) - Dustin Moris Gorski
- rename AGENT.md to AGENTS.md - ([2cd3764](https://github.com/dustedcodes/go-pkg/commit/2cd3764568b455ff6cb5cfcb932d59753121f4b4)) - Dustin Moris Gorski

- - -

## [v0.2.0](https://github.com/dustedcodes/go-pkg/compare/c0c39fc606c2bcc8fbbb47da2b67880c703eece4..v0.2.0) - 2026-12-14
#### Security
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**passwd**) cap password length before hashing - ([7185ff3](https://github.com/dustedcodes/go-pkg/commit/7185ff37d4f75d70640e7a2bb01787e3a397a2ad)) - Dustin Moris Gorski, Claude Opus 5.5
- (**redirect**) normalize backslashes in TrailingSlash to prevent open redirects - ([db32a5e](https://github.com/dustedcodes/go-pkg/commit/db32a5e34885a11a65b27da1b8a2443a8824cb4d)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**token**) limit tokens to MaxLength bytes - ([f5a42ec](https://github.com/dustedcodes/go-pkg/commit/f5a42ecdc3dabb05cc2dbd4cf3d44594dcc99ad6)) - Dustin Moris Gorski, Claude Opus 5.5
- upgrade Go to 1.27.5 for GO-2026-7052 and GO-2026-7038 - ([b66a407](https://github.com/dustedcodes/go-pkg/commit/b66a4076faba201c5478c0262a6b314fb718426f)) - Dustin Moris Gorski, Claude Opus 5.5
#### Features
- (**assets**) add NewMiddlewareFS and skip empty CSS/JS virtual bundles - ([17960b9](https://github.com/dustedcodes/go-pkg/commit/17960b98e969226a59b8a659dca47c77c2178231)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**atom**) validate feeds against RFC 4287 and fix the namespace in XMLName - ([bacd3e0](https://github.com/dustedcodes/go-pkg/commit/bacd3e01fc7a9667e8c9fa909ae46d7329e109dd)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**firewall**) validate AllowHosts entries, LimitRequestBody with early 413 - ([b5b9b25](https://github.com/dustedcodes/go-pkg/commit/b5b9b25a830c5f3729dd7c013dfa8751f943e56b)) - Dustin Moris Gorski, Claude Opus 5.5
- (**firewall**) add fail-closed AllowHosts middleware - ([6c9f3c3](https://github.com/dustedcodes/go-pkg/commit/6c9f3c3d85742407fb308ad3afe6442ee386a1ed)) - Dustin Moris Gorski
- (**headers**) improve security headers defaults, options, and constants - ([b1fe639](https://github.com/dustedcodes/go-pkg/commit/b1fe63963c170d95021859c0f58a87b6e358e3c4)) - Dustin Moris Gorski
- (**headers**) add CrossOriginResourcePolicy option to SecurityOptions - ([ee2c447](https://github.com/dustedcodes/go-pkg/commit/ee2c447e8e507be8557a2362ea4a25c14ffbe4b1)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**healthz**) 405 on probe paths, log failed checks, consistent "ok" - ([ca556b8](https://github.com/dustedcodes/go-pkg/commit/ca556b8b907506f6c132607025d362acd2e4b244)) - Dustin Moris Gorski, Claude Opus 5.5
- (**htmlview**) add NewWriterFS for fs.FS and embed.FS support - ([f1b6ac5](https://github.com/dustedcodes/go-pkg/commit/f1b6ac554690006239987e78fd5b6ffad3e30eb1)) - Dustin Moris Gorski
- (**httplogger**) add TrustedProxies and DisableHeaderLogging config options - ([7aa29d2](https://github.com/dustedcodes/go-pkg/commit/7aa29d2a27c7bb7a6842946dfcfe44038e095bba)) - Dustin Moris Gorski
- (**proxy**) share trusted-proxy, HTTPS, and XFF helpers across middlewares - ([8e4c4f0](https://github.com/dustedcodes/go-pkg/commit/8e4c4f028ab4e54aa70c99ef900a34a43cebf4b1)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**requestlog**) move httplogger to http/middleware/requestlog, trust request IDs from proxies only - ([5846eb9](https://github.com/dustedcodes/go-pkg/commit/5846eb9b440e2526aef2ca5805f227400dd1698e)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**rss**) validate feeds, fix version 2.0, typed dates and Duration TTL - ([1202690](https://github.com/dustedcodes/go-pkg/commit/1202690a09b615416654ded570b34ac0e8a7ab8f)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**sitemap**) validate entries, enforce size limits, typed fields, sitemap index - ([7c2348b](https://github.com/dustedcodes/go-pkg/commit/7c2348bbaccccba35f3e9fcca3f504a33f49be4a)) - Dustin Moris Gorski, Claude Opus 5.5
- (**slogctx**) add Log for logging at any level with key-value args - ([5dabf22](https://github.com/dustedcodes/go-pkg/commit/5dabf2236bb096c432efeee1b2882bacc27f95a6)) - Dustin Moris Gorski, Claude Opus 5.5
- add sentinel errors across packages and guard nil receivers - ([1f0b5d0](https://github.com/dustedcodes/go-pkg/commit/1f0b5d02c16781d69e8ff003fb8e8129cee2adf5)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) finalize v1.0.0 API ergonomics and security hardening - ([7400848](https://github.com/dustedcodes/go-pkg/commit/740084855c9a90406f606fbcf2500963bce106fd)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) consolidate v1 APIs and close remaining security hardening items - ([939e791](https://github.com/dustedcodes/go-pkg/commit/939e79128cea1f7aa5ccaed217ea4210c9974bc6)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) improve API ergonomics, safety defaults, and middleware composition - ([975a967](https://github.com/dustedcodes/go-pkg/commit/975a967df3d7282ca67c7d7c66fb7f537090175c)) - Dustin Moris Gorski
#### Bug Fixes
- (**aescrypt**) use NewGCMWithRandomNonce so AES-GCM works in FIPS 140-only mode - ([2222374](https://github.com/dustedcodes/go-pkg/commit/222237440f3e839953b68b8ff4b3ad131a9e3651)) - Dustin Moris Gorski, Claude Opus 5.5
- (**assets**) guard directory serving, resolve absolute dirPath, and harden ExtraMIMETypes - ([b782fa0](https://github.com/dustedcodes/go-pkg/commit/b782fa085b2a83e897808773ffd6c28fe06f9cdb)) - Dustin Moris Gorski
- (**assets**) ignore Options.DevMode in NewFS - ([0007d8c](https://github.com/dustedcodes/go-pkg/commit/0007d8c4a8d17a2476826168bf8d539a8e908ccc)) - Dustin Moris Gorski
- (**atom**) omit empty Text.Type attribute in XML output - ([f0076fa](https://github.com/dustedcodes/go-pkg/commit/f0076fa3df77d8cb351e98d3cfdea85fbf316304)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**dotenv**) strip inline comments, reject unterminated quotes, validate keys - ([d67d75e](https://github.com/dustedcodes/go-pkg/commit/d67d75efa8cd6e155fc7af744606c58764b4fef6)) - Dustin Moris Gorski, Claude Opus 5.5
- (**env,slogctx**) clone caller slices in env.Strings and slogctx.WithAttrs - ([d9878b6](https://github.com/dustedcodes/go-pkg/commit/d9878b6e7ac579f77177adf0a6cbd089695b0fc6)) - Dustin Moris Gorski
- (**firewall,chain**) guard nil r.Body in LimitRequestSize and nil return in Compose - ([4564c16](https://github.com/dustedcodes/go-pkg/commit/4564c162426605fc75d355cbacfe7f14a9f63ae0)) - Dustin Moris Gorski
- (**firewall,redirect**) match port-less host entries on any port - ([e263605](https://github.com/dustedcodes/go-pkg/commit/e263605732b2edcec99ea4a039f2c1e0484dd9e1)) - Dustin Moris Gorski, Claude Opus 5.5
- (**htmlview**) use path.Base for io/fs and check ErrLayoutNotDefined on HotReload - ([109188a](https://github.com/dustedcodes/go-pkg/commit/109188a781d6b373c910618c71fd133a394315d1)) - Dustin Moris Gorski
- (**htmlview**) guard zero-value Writer and nil ResponseWriter in WriteView - ([e8462d5](https://github.com/dustedcodes/go-pkg/commit/e8462d53d80c878c1783885748e652494122237f)) - Dustin Moris Gorski
- (**http**) guard nil receivers in atom, rss, and sitemap builders - ([0a824ba](https://github.com/dustedcodes/go-pkg/commit/0a824ba78ae5e15a66bf5066cbe94344b37dff60)) - Dustin Moris Gorski
- (**httplogger**) record implicit 200 status on pre-header FlushError - ([fc32307](https://github.com/dustedcodes/go-pkg/commit/fc32307ff68faf0ad63db947d432e506dbcf63ce)) - Dustin Moris Gorski
- (**logfmt**) stop echoing raw input in ParseLevel and escape raw invalid UTF-8 bytes - ([c36a965](https://github.com/dustedcodes/go-pkg/commit/c36a965f69e453d4f84a95451e79238f0156a381)) - Dustin Moris Gorski
- (**logfmt**) unlock color-mode mutex via defer to prevent deadlock on panic - ([e779cff](https://github.com/dustedcodes/go-pkg/commit/e779cffeeaa409d0390fcc1c0142cf7cf44c8e5c)) - Dustin Moris Gorski
- (**middleware**) default nil next handler to http.NotFoundHandler consistently - ([bb5c3aa](https://github.com/dustedcodes/go-pkg/commit/bb5c3aa617cf729dbd9f243f24a67063d7ee9398)) - Dustin Moris Gorski
- (**netutil**) reject empty host ports and rename LookupHost to MatchHost - ([e479721](https://github.com/dustedcodes/go-pkg/commit/e47972118b93fd7c4113d18500b6de1e1f510a4c)) - Dustin Moris Gorski, Claude Opus 5.5
- (**netutil**) reject invalid ports, bracketed IPv4, and zoned IPv6 - ([faeefbb](https://github.com/dustedcodes/go-pkg/commit/faeefbbd8895da4e76a457baf5d5225ac9323138)) - Dustin Moris Gorski
- (**passwd**) flatten nested errors and return cloned slice in Violations - ([37c3e37](https://github.com/dustedcodes/go-pkg/commit/37c3e37903e36bf23d247ba180d7f8233f0406f5)) - Dustin Moris Gorski
- (**recoverer**) log panics by default, abort started responses, shared recorder - ([b00bc07](https://github.com/dustedcodes/go-pkg/commit/b00bc07e9ff82a40b32b358f6ebbfe39047fb024)) - Dustin Moris Gorski, Claude Opus 5.5
- (**redirect**) normalize destinations, reject key collisions, and share netutil.NormalizePrefixes - ([d6da4af](https://github.com/dustedcodes/go-pkg/commit/d6da4afbf6634eb4d6cbaf8551b8c9abbfc757df)) - Dustin Moris Gorski
- (**redirect**) tighten host validation and share via netutil.IsValidHost - ([b6d821a](https://github.com/dustedcodes/go-pkg/commit/b6d821a3e732ec069947d38dac30a5a446921237)) - Dustin Moris Gorski
- (**sig**) reject panicking or non-unique hash factories in New - ([3518d1e](https://github.com/dustedcodes/go-pkg/commit/3518d1e4b7c44eeb63daaca168b9c56705c92a1f)) - Dustin Moris Gorski, Claude Opus 5.5
- (**sig**) reject HashFactory returning a nil hash.Hash in New - ([4cbe490](https://github.com/dustedcodes/go-pkg/commit/4cbe49046401828b2accac64890a6766c5d9a331)) - Dustin Moris Gorski
- (**webfile,dotenv**) preserve ErrUnexpectedEOF, deduplicate hashing, and split lines in bytes - ([ea1bf1c](https://github.com/dustedcodes/go-pkg/commit/ea1bf1cf6f8f3f18927f6164dbad6867dffd1ad9)) - Dustin Moris Gorski
- polish passwd validation order, base36 empty check, sitemap DateOnly, and godocs - ([5d345a8](https://github.com/dustedcodes/go-pkg/commit/5d345a82e7b6a0b1b520d60e201593dcde511f7c)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) use last X-Forwarded-Proto token in proxy.IsHTTPS and return error from sig.Signer.Sign - ([fac2b80](https://github.com/dustedcodes/go-pkg/commit/fac2b80327beafd09a9843d969eb7c3928e67f43)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) harden proxy logging, error redaction, hidden assets, and v1 APIs - ([606ff46](https://github.com/dustedcodes/go-pkg/commit/606ff461ea0ac94a3ce58e50d39f010d8ac45a6c)) - Dustin Moris Gorski
#### Performance Improvements
- (**passwd**) parse the default Argon2id strategy once - ([209127b](https://github.com/dustedcodes/go-pkg/commit/209127b3a891eb38984e0c7e1bc3feb0b0b88fc0)) - Dustin Moris Gorski, Claude Opus 5.5
#### Documentation
- (**readme**) add package dependency graph - ([94726c3](https://github.com/dustedcodes/go-pkg/commit/94726c3469179ae703ad0878f520c6ef60dc0f01)) - Dustin Moris Gorski, Claude Opus 5.5
- state commit convention rule plainly with its reason - ([f6766e1](https://github.com/dustedcodes/go-pkg/commit/f6766e140d3deb4a4be38ace6afea2142ada3f0b)) - Dustin Moris Gorski, Claude Opus 5.5
- fix server example host port and document r.Proto preconditions - ([431053c](https://github.com/dustedcodes/go-pkg/commit/431053ca5de01baf0767ae87c163f665e684d873)) - Dustin Moris Gorski
- add avoid code duplication principle to AGENT.md - ([4cd8f82](https://github.com/dustedcodes/go-pkg/commit/4cd8f82bbb2bb6e45021a6296f73657982a3096a)) - Dustin Moris Gorski
- codify receiver guards, sentinel errors, and concurrency rules in AGENT.md - ([09d5403](https://github.com/dustedcodes/go-pkg/commit/09d54037cd14e3ae700fc94b32e60d87bb92e1ae)) - Dustin Moris Gorski, Claude Opus 5.5
- add DOCUMENTATION.md reference for all packages - ([8be74d2](https://github.com/dustedcodes/go-pkg/commit/8be74d2b1bfe57a173a9f8e1c6b2977a04fe6e50)) - Dustin Moris Gorski, Claude Opus 5.5
- add CLAUDE.md pointing to AGENT.md - ([6480fbe](https://github.com/dustedcodes/go-pkg/commit/6480fbe11ff29e52f35adca3a9ba8363b17bfc1d)) - Dustin Moris Gorski, Claude Opus 5.5
- document new HTTP middleware, fs.FS, and httplogger options - ([5067f6f](https://github.com/dustedcodes/go-pkg/commit/5067f6f5df402b62c93afce1b8048cf8ed60a0d5)) - Dustin Moris Gorski
#### Refactoring
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**aescrypt,pkcs7**) remove AES-CBC mode and pkcs7 package - ([39f66e7](https://github.com/dustedcodes/go-pkg/commit/39f66e77b3f27399df9d035c250767aada6eaf4e)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**assets**) single fs.FS constructor, immutable bundles, static ETags - ([932cadb](https://github.com/dustedcodes/go-pkg/commit/932cadb80131abaea034f14de8de5cdc87d5797b)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**atom**) typed time.Time timestamps instead of strings - ([6c1515d](https://github.com/dustedcodes/go-pkg/commit/6c1515dbe5b2c6a7a609d930b0504e204f581481)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**compare**) remove security/compare package - ([ab66228](https://github.com/dustedcodes/go-pkg/commit/ab6622892e39298e73679a8422ceeb7f1578a6bd)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**env**) trim every value, drop TrimmedString, generic typed parsing - ([67bfe28](https://github.com/dustedcodes/go-pkg/commit/67bfe2809a2145d8b5b8285dc12d0ef149a0d9bf)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**headers**) single Security(Options) constructor, typed values, COEP - ([c476f3d](https://github.com/dustedcodes/go-pkg/commit/c476f3d804efe18351d58505da3722ff5ca10faf)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**headers**) make zero-value SecurityOptions apply safe defaults - ([786201a](https://github.com/dustedcodes/go-pkg/commit/786201aa99d5abb3f4c3fe48efe2db97fcd5a8a8)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**htmlview**) Renderer over a required fs.FS, status-code validation - ([ad0ab7e](https://github.com/dustedcodes/go-pkg/commit/ad0ab7e316661e5b7951294b6eda469b35b095eb)) - Dustin Moris Gorski, Claude Opus 5.5
- (**logfmt**) simpler handler cloning, shared trace detection, more tests - ([6973c21](https://github.com/dustedcodes/go-pkg/commit/6973c2156e83cc0946604792d3e39be92063907b)) - Dustin Moris Gorski, Claude Opus 5.5
- (**netutil**) prefix sentinel errors with package name - ([7e31192](https://github.com/dustedcodes/go-pkg/commit/7e31192e9835a3b6babd95af956d97783d5a4f03)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**parse**) remove config/parse package - ([54ae689](https://github.com/dustedcodes/go-pkg/commit/54ae68927f999f6edaffcb4a32954322e46ceee8)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**passwd**) single Hasher, PHC hash format, and NIST default policy - ([daa9fee](https://github.com/dustedcodes/go-pkg/commit/daa9fee522f8427bf0f8ea677c81f54516214ac4)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**passwd**) remove legacy PBKDF2 hash verification - ([91445ff](https://github.com/dustedcodes/go-pkg/commit/91445ff1789680dbc9ab00646e8601bf3e0d76f7)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**proxy**) smaller public surface, clean prefix errors, clamp proxyCount - ([6389b14](https://github.com/dustedcodes/go-pkg/commit/6389b14ac9b1911fce1f9126e42ea04ee9f49cd8)) - Dustin Moris Gorski, Claude Opus 5.5
- (**proxy**) share comma-separated header token splitting - ([9a494cf](https://github.com/dustedcodes/go-pkg/commit/9a494cff8a6a99ac998540cf7eb583fd105378b6)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**redirect**) errors name the entry, flatten host chains, ErrNoHosts - ([24462a7](https://github.com/dustedcodes/go-pkg/commit/24462a72289b825d0855b4444eadc401adfdb2d4)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**rng**) rename Int to IntN and drop unreachable ErrRandom - ([0b0bf22](https://github.com/dustedcodes/go-pkg/commit/0b0bf22091f2df70ac6254da089c59c9334a51bd)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**sig**) New(crypto.Hash, key) with SHA-2/SHA-3 only and 16-byte minimum keys - ([01cee7e](https://github.com/dustedcodes/go-pkg/commit/01cee7e5ba4b1e4335c643d4f2e96851821a3c78)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**token**) binary token plaintext, ExpiresAt, and synctest-driven tests - ([c4fca84](https://github.com/dustedcodes/go-pkg/commit/c4fca8413d0211222058e9b8a91d9016228bcbe1)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**token**) remove legacy v1 support and validate key IDs before lookup - ([9a32ffa](https://github.com/dustedcodes/go-pkg/commit/9a32ffa78c80cb555cbd6369993f2424e7b14035)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**webfile**) remove HMACSHA256 in favour of security/sig - ([9cbc436](https://github.com/dustedcodes/go-pkg/commit/9cbc43686bc4ae6eacee9820d55897dd4072645e)) - Dustin Moris Gorski, Claude Opus 5.5
- (**xml**) share header and indentation handling via internal/xmlenc - ([e88e12e](https://github.com/dustedcodes/go-pkg/commit/e88e12e1c0e4d8145868c43c406fbf17d4b6cc99)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) remove superseded and unused utility packages - ([80d038a](https://github.com/dustedcodes/go-pkg/commit/80d038ac54671a0c6b0c033f24db1cd607c1aea4)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) move forwarding header resolution from httplogger to proxy - ([1c0915e](https://github.com/dustedcodes/go-pkg/commit/1c0915e972541bcd889ae893e0046240b2664fd0)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) make public APIs consistent and idiomatic - ([c11b7ef](https://github.com/dustedcodes/go-pkg/commit/c11b7eff55355fa34231173a6c4ffa4c409776fe)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) align remaining exported naming and godoc with Go idioms - ([32bdb13](https://github.com/dustedcodes/go-pkg/commit/32bdb13e99ae127ad952d79343dc6daa82d3491d)) - Dustin Moris Gorski
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) rename packages and identifiers to idiomatic Go names - ([906895f](https://github.com/dustedcodes/go-pkg/commit/906895f7b350ee574ca9977082f65640eef4df9c)) - Dustin Moris Gorski, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) remove deprecated legacy and unsafe APIs - ([b2136a5](https://github.com/dustedcodes/go-pkg/commit/b2136a50b93b781871d5831aecb57ff39edcc0d0)) - Dustin Moris Gorski

- - -

## [v0.1.0](https://github.com/dustedcodes/go-pkg/compare/2d274fbabd3d5f97ca15305a5600831c62c1b124..v0.1.0) - 2026-12-07
#### Security
- upgrade to Go 1.27.4, harden security, fix bugs, and modernize CI/linting - ([de4846b](https://github.com/dustedcodes/go-pkg/commit/de4846bdfaaed486c092c5b3230ba344ff663768)) - Dustin Moris Gorski
#### Features
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**logging**) replace stackdriver and prettylog with logfmt handler - ([a343a11](https://github.com/dustedcodes/go-pkg/commit/a343a115b507737609861495c536ba5f894e40ec)) - Dustin Moris Gorski
- add v2 AES-GCM tokens, trusted-proxy CIDRs, fuzz tests, SHA-pinned CI, and AGENT/SECURITY docs - ([1334ef2](https://github.com/dustedcodes/go-pkg/commit/1334ef2bc3dbcd9abaec21ce2ac3211a520254c0)) - Dustin Moris Gorski
- migrate packages from dusted-go into go-pkg monorepo - ([f6e5858](https://github.com/dustedcodes/go-pkg/commit/f6e58586c5cf7e6c484700c8c6deebb40812a2c2)) - Dustin Moris Gorski
#### Documentation
- add Cocogitto changelog separator to RELEASE_NOTES.md - ([d3132a1](https://github.com/dustedcodes/go-pkg/commit/d3132a1188ea3e49de85b46ca4e79637ff288b76)) - Dustin Moris Gorski
#### Refactoring
- (**httplogger**) replace google/uuid with stdlib UUIDv4 generator - ([bcf9d6f](https://github.com/dustedcodes/go-pkg/commit/bcf9d6fd60f4ca712ad057f6d31e88b8c5149ad5)) - Dustin Moris Gorski

- - -



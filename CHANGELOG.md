# Changelog

## [0.9.2](https://github.com/corazawaf/coraza-spoa/compare/v0.9.1...v0.9.2) (2026-12-23)


### Bug Fixes

* **deps:** update all non-major dependencies in .github/workflows/release-please.yml ([#419](https://github.com/corazawaf/coraza-spoa/issues/419)) ([57cd5de](https://github.com/corazawaf/coraza-spoa/commit/57cd5de2974e03c23fe1bb390fece8684791e7bd))
* **deps:** update corazawaf packages in go.mod ([#421](https://github.com/corazawaf/coraza-spoa/issues/421)) ([0ec98ec](https://github.com/corazawaf/coraza-spoa/commit/0ec98ec942038ed14d8f9d860816d98bd4b62ec1))
* **deps:** update corazawaf packages to v3.8.2 ([974e829](https://github.com/corazawaf/coraza-spoa/commit/974e829e137f4f32e6c5e3b7daec1f774eaa876d))
* **deps:** update corazawaf packages to v3.9.0 in go.mod ([#420](https://github.com/corazawaf/coraza-spoa/issues/420)) ([2161ac0](https://github.com/corazawaf/coraza-spoa/commit/2161ac02d653abb57bc8166945d2069e7acd1322))
* **deps:** update module golang.org/x/net to v0.64.0 [security] ([381ab07](https://github.com/corazawaf/coraza-spoa/commit/381ab07a0feda6c948bf136af9936eb071c98c48))

## [0.9.1](https://github.com/corazawaf/coraza-spoa/compare/v0.9.0...v0.9.1) (2026-10-07)


### Bug Fixes

* **deps:** update module github.com/corazawaf/coraza/v3 to v3.8.1 [security] ([#405](https://github.com/corazawaf/coraza-spoa/issues/405)) ([ded94c2](https://github.com/corazawaf/coraza-spoa/commit/ded94c21b1f38747f8f2675db3ef29794944efd1))

## [0.9.0](https://github.com/corazawaf/coraza-spoa/compare/v0.8.0...v0.9.0) (2026-09-27)


### Features

* **metrics:** label uncorrelated responses by application ([58f0154](https://github.com/corazawaf/coraza-spoa/commit/58f0154c1cfad31041779324fe7d481221197976))


### Bug Fixes

* deny when response check is disabled or the error can't be reported ([f70cf4e](https://github.com/corazawaf/coraza-spoa/commit/f70cf4eadc9b7879c7910994e98c8133937156d7))
* don't panic the SPOE stream on an uncorrelated coraza-res ([013a5de](https://github.com/corazawaf/coraza-spoa/commit/013a5de84bd794e4925da9f32a0a2288a1388bb5))
* don't panic the SPOE stream on an uncorrelated coraza-res ([b660b06](https://github.com/corazawaf/coraza-spoa/commit/b660b06f33dfacc5d396bcc6524bb8f9c30673c8)), closes [#169](https://github.com/corazawaf/coraza-spoa/issues/169)
* fail closed on an uncorrelated coraza-res ([895864e](https://github.com/corazawaf/coraza-spoa/commit/895864e1d4d35473604f4415b862713122c03fd7))

## [0.8.0](https://github.com/corazawaf/coraza-spoa/compare/v0.7.3...v0.8.0) (2026-09-26)


### Features

* serve health checks on the metrics listener ([#398](https://github.com/corazawaf/coraza-spoa/issues/398)) ([a05e05d](https://github.com/corazawaf/coraza-spoa/commit/a05e05de59c1c990e4473d99c999d155cf4928bc))


### Bug Fixes

* **config:** replace the default application on reload ([464f1ae](https://github.com/corazawaf/coraza-spoa/commit/464f1aee5d55e883837487061d46b8ac1b34896b))

## [0.7.3](https://github.com/corazawaf/coraza-spoa/compare/v0.7.2...v0.7.3) (2026-09-01)


### Bug Fixes

* correlate response for interrupted requests in detect-only mode ([15bef59](https://github.com/corazawaf/coraza-spoa/commit/15bef596c2a3820885318f2844fbf16196d2ae90))
* **deps:** update all non-major dependencies in .github/workflows/test.yaml ([23b65d9](https://github.com/corazawaf/coraza-spoa/commit/23b65d9949236db87c8d4a9cf5dba5e5da841b02))
* **deps:** update all non-major dependencies to v2.24.0 in go.mod ([#387](https://github.com/corazawaf/coraza-spoa/issues/387)) ([b82567e](https://github.com/corazawaf/coraza-spoa/commit/b82567eb933a53e8fec22489e19461136991a1d8))
* **deps:** update all non-major dependencies to v2.25.0 in go.mod ([#391](https://github.com/corazawaf/coraza-spoa/issues/391)) ([bcf87be](https://github.com/corazawaf/coraza-spoa/commit/bcf87be99ade4b7c423900976d3d3af76ee96e5b))
* **deps:** update module github.com/fsnotify/fsnotify to v1.10.1 in go.mod ([#371](https://github.com/corazawaf/coraza-spoa/issues/371)) ([70845b1](https://github.com/corazawaf/coraza-spoa/commit/70845b1d4fb075c09d5b9da2e2d5646f0fec6b42))
* **deps:** update module github.com/prometheus/client_golang to v1.24.0 in go.mod ([#389](https://github.com/corazawaf/coraza-spoa/issues/389)) ([472f44d](https://github.com/corazawaf/coraza-spoa/commit/472f44d3bc32ffb31713eb4a644a0b2e475d1e39))
* **deps:** update module github.com/prometheus/client_golang to v1.24.1 in go.mod ([#390](https://github.com/corazawaf/coraza-spoa/issues/390)) ([8181ca9](https://github.com/corazawaf/coraza-spoa/commit/8181ca9429efee124b1b26bba82889b36abaa8dd))
* support unix-socket bind under hardened systemd unit ([a8672f3](https://github.com/corazawaf/coraza-spoa/commit/a8672f356a38557869d048093761144094e1b865))
* surface -validate errors on stderr and name the failing application ([e57ead0](https://github.com/corazawaf/coraza-spoa/commit/e57ead06702191073bf2ea9be55c38eb393cc828))

## [0.7.2](https://github.com/corazawaf/coraza-spoa/compare/v0.7.1...v0.7.2) (2026-05-16)


### Bug Fixes

* **deps:** update module github.com/fsnotify/fsnotify to v1.10.0 in go.mod ([#369](https://github.com/corazawaf/coraza-spoa/issues/369)) ([2a3cfd7](https://github.com/corazawaf/coraza-spoa/commit/2a3cfd7d4f9bda86bf0933b542124da4c2a49dce))

## [0.7.1](https://github.com/corazawaf/coraza-spoa/compare/v0.7.0...v0.7.1) (2026-05-08)


### Bug Fixes

* **deps:** update all non-major dependencies in .github/workflows/ftw.yaml ([4e6ec42](https://github.com/corazawaf/coraza-spoa/commit/4e6ec428f4561d0133c8675151f6ed23750c34fc))
* **deps:** update all non-major dependencies in go.mod ([6a78fcf](https://github.com/corazawaf/coraza-spoa/commit/6a78fcfad9db4eb45ef3aaea0eec89850fc9d0c0))
* **ttlcache:** precise expiry boundary, accurate doc comment, eager-Get test coverage ([#353](https://github.com/corazawaf/coraza-spoa/issues/353)) ([298ceee](https://github.com/corazawaf/coraza-spoa/commit/298ceee4cba24530d526ba879adc37e08d945455)), closes [#134](https://github.com/corazawaf/coraza-spoa/issues/134)

## [0.7.0](https://github.com/corazawaf/coraza-spoa/compare/v0.6.1...v0.7.0) (2026-04-07)


### Features

* add detect-only mode for response evaluation ([1770948](https://github.com/corazawaf/coraza-spoa/commit/1770948fd80cea3e9cb4c2bcf18644032267b2ce))


### Bug Fixes

* prevent race between detect-only goroutines and DrainDetectOnly ([31434db](https://github.com/corazawaf/coraza-spoa/commit/31434dbdcdd2e9e25647c8c717463d1b84e0eae9))

## [0.6.1](https://github.com/corazawaf/coraza-spoa/compare/v0.6.0...v0.6.1) (2026-04-02)


### Bug Fixes

* **deps:** update all non-major dependencies in .github/workflows/test.yaml ([f90e4bb](https://github.com/corazawaf/coraza-spoa/commit/f90e4bb9f2ca3f31c50211591cb510effe0c2e7c))
* **ftw:** add explanations for all ignored FTW tests ([9cd245c](https://github.com/corazawaf/coraza-spoa/commit/9cd245c43f30d5e9e00fa87d3738943028e122f2))
* **ftw:** set log level to info so WARNING/NOTICE rule matches are visible ([517e378](https://github.com/corazawaf/coraza-spoa/commit/517e37877c52f13c8601157b359cb1012fc29f7f))

## [0.6.0](https://github.com/corazawaf/coraza-spoa/compare/v0.5.1...v0.6.0) (2026-03-01)


### Features

* add txn.coraza.rules_hit variable for detection-only rule match counting ([#314](https://github.com/corazawaf/coraza-spoa/issues/314)) ([ebe2937](https://github.com/corazawaf/coraza-spoa/commit/ebe29371effdd75044a79c7450831b3dfd11bd46))
* **metrics:** add anomaly_score and rule_ids  variables  ([#319](https://github.com/corazawaf/coraza-spoa/issues/319)) ([5cf02ac](https://github.com/corazawaf/coraza-spoa/commit/5cf02acc26df941e4a8382276c223664cefa27f5))


### Bug Fixes

* change extend config from local to GitHub ([#311](https://github.com/corazawaf/coraza-spoa/issues/311)) ([8404373](https://github.com/corazawaf/coraza-spoa/commit/8404373ebe655cd5c1d364d3127cddc3e7feac1f))
* **deps:** update all non-major dependencies to v2.21.0 in go.mod ([#328](https://github.com/corazawaf/coraza-spoa/issues/328)) ([b2029f6](https://github.com/corazawaf/coraza-spoa/commit/b2029f6f1d6095ec2427098fc24b1d310630c421))

## [0.5.1](https://github.com/corazawaf/coraza-spoa/compare/v0.5.0...v0.5.1) (2026-02-02)


### Bug Fixes

* **deps:** update all non-major dependencies in .github/workflows/test.yaml ([#303](https://github.com/corazawaf/coraza-spoa/issues/303)) ([739228a](https://github.com/corazawaf/coraza-spoa/commit/739228a20df80d05650c4a3f78b4d7f74d0e497d))
* **deps:** update module github.com/corazawaf/coraza-coreruleset/v4 to v4.21.0 in go.mod ([#299](https://github.com/corazawaf/coraza-spoa/issues/299)) ([8649493](https://github.com/corazawaf/coraza-spoa/commit/8649493302807a4a7b92894a9873391127907f45))
* **deps:** update module github.com/corazawaf/coraza-coreruleset/v4 to v4.22.0 in go.mod ([e19401e](https://github.com/corazawaf/coraza-spoa/commit/e19401e3465a075eb518a1a4ea4e1b57fd61eb02))

## [0.5.0](https://github.com/corazawaf/coraza-spoa/compare/v0.4.0...v0.5.0) (2025-11-28)


### Features

* replace duplicate crs version pinning ([6808ae0](https://github.com/corazawaf/coraza-spoa/commit/6808ae0a8554b271a11da1122f30af581d602cb0))


### Bug Fixes

* **deps:** update all non-major dependencies in .github/workflows/container-image.yaml ([8720b12](https://github.com/corazawaf/coraza-spoa/commit/8720b123e9691fe4efacfe1867b119c2ff7a8b74))
* **deps:** update module github.com/prometheus/client_golang to v1.23.2 in go.mod ([#277](https://github.com/corazawaf/coraza-spoa/issues/277)) ([266cf75](https://github.com/corazawaf/coraza-spoa/commit/266cf755ef1a876748f2a8d48ddc632ec7a4f4ed))

## [0.4.0](https://github.com/corazawaf/coraza-spoa/compare/v0.3.0...v0.4.0) (2025-09-05)


### Features

* add support for ftw-tests ([dcabd18](https://github.com/corazawaf/coraza-spoa/commit/dcabd18b68987111d28e93df7af69a70e59990ef))
* print matched error logs as json if requested ([f4684ed](https://github.com/corazawaf/coraza-spoa/commit/f4684ededd43455fe0592fad5cb34814e1130854))


### Bug Fixes

* **deps:** update all non-major dependencies in .github/workflows/container-image.yaml ([#261](https://github.com/corazawaf/coraza-spoa/issues/261)) ([9b4a2bb](https://github.com/corazawaf/coraza-spoa/commit/9b4a2bb3a7f99f9c5167ef79d6fcb1d7545e50b6))
* **deps:** update all non-major dependencies in .github/workflows/test.yaml ([#268](https://github.com/corazawaf/coraza-spoa/issues/268)) ([1d83755](https://github.com/corazawaf/coraza-spoa/commit/1d83755b6b44c06ba9a68b9aa315043cf7d8a899))
* **deps:** update module github.com/corazawaf/coraza-coreruleset/v4 to v4.16.0 in go.mod ([#259](https://github.com/corazawaf/coraza-spoa/issues/259)) ([2f9819c](https://github.com/corazawaf/coraza-spoa/commit/2f9819c769d9b52afcb3becc78bfed79ce148f39))
* **deps:** update module github.com/prometheus/client_golang to v1.23.1 in go.mod ([3866c1b](https://github.com/corazawaf/coraza-spoa/commit/3866c1bcc1ca96e7013fc6d87b7ab395724cb0b0))

## [0.3.0](https://github.com/corazawaf/coraza-spoa/compare/v0.2.0...v0.3.0) (2025-07-02)


### Features

* add SetServerName to transaction ([c5252cc](https://github.com/corazawaf/coraza-spoa/commit/c5252cc794600345c028de58f3047baedf732300))

## 0.2.0 (2025-06-26)


### Features

* add -version flag for printing version and build info ([#214](https://github.com/corazawaf/coraza-spoa/issues/214)) ([153d4fb](https://github.com/corazawaf/coraza-spoa/commit/153d4fb4677ed0ea4bedfb15cc6469ab89cb17ec)), closes [#117](https://github.com/corazawaf/coraza-spoa/issues/117)
* replace request hook in example ([07483bc](https://github.com/corazawaf/coraza-spoa/commit/07483bc005c0c9b28aed8f0e0cdb2cd595339ef6)), closes [#111](https://github.com/corazawaf/coraza-spoa/issues/111)
* Reuse haproxy unique_id if present ([bfd8b24](https://github.com/corazawaf/coraza-spoa/commit/bfd8b2466ecd6f52e7193a26250710ed803fe1ca))
* support the users to configure the traffic fields they need to forward in HAProxy configuration file ([11c9415](https://github.com/corazawaf/coraza-spoa/commit/11c9415375c76d9edfd43d711f2f9cfc890abe5d))


### Bug Fixes

* 5 by validating null queries ([d828d74](https://github.com/corazawaf/coraza-spoa/commit/d828d74f60896568c5bbf71eb0de045b986e8182))
* **build:** set arch in magefile ([8482824](https://github.com/corazawaf/coraza-spoa/commit/8482824b360c5d29c0d85296b55dfb22322c7439))
* **ci:** minor corrections from code review ([e3e7b9d](https://github.com/corazawaf/coraza-spoa/commit/e3e7b9df73ab5af3b67fb9705a9a3226cc25df5a))
* **ci:** only use main branch for tags ([69403c6](https://github.com/corazawaf/coraza-spoa/commit/69403c6b8a1124d30f37375cc03df3fb812a8fd7))
* **ci:** run build on all branches ([e8f614b](https://github.com/corazawaf/coraza-spoa/commit/e8f614ba55f49dbf965e7f10c90edb54d37dc9dd))
* **ci:** set correct build output dir ([5dba63d](https://github.com/corazawaf/coraza-spoa/commit/5dba63d9522688884cdad71c4d5ac643a698742c))
* **ci:** use variable instead of fixed name ([e619181](https://github.com/corazawaf/coraza-spoa/commit/e619181264be4ea9cc83463b165c6b0aeea132ec))
* **config:** image build ([#100](https://github.com/corazawaf/coraza-spoa/issues/100)) ([b93d995](https://github.com/corazawaf/coraza-spoa/commit/b93d995fca765c8f27db651fb57dafed84eec34a))
* **deps:** update all non-major dependencies in go.mod ([#207](https://github.com/corazawaf/coraza-spoa/issues/207)) ([1dfb95f](https://github.com/corazawaf/coraza-spoa/commit/1dfb95fad3a7efc7f40a71bef5dd4b47a16ce869))
* **deps:** update all non-major dependencies to v2.16.1 in go.mod ([cfcabe5](https://github.com/corazawaf/coraza-spoa/commit/cfcabe5b78150d0e953adcab945714fe32ac0978))
* **deps:** update all non-major dependencies to v2.17.1 in go.mod ([#193](https://github.com/corazawaf/coraza-spoa/issues/193)) ([e7b0f46](https://github.com/corazawaf/coraza-spoa/commit/e7b0f46dbb28d154e3938b2c8e0f4e118a580bc7))
* **deps:** update all non-major dependencies to v2.18.0 in go.mod ([#199](https://github.com/corazawaf/coraza-spoa/issues/199)) ([a76c32f](https://github.com/corazawaf/coraza-spoa/commit/a76c32fea62f4abbb20b7f3063d4f8f85a7bda4d))
* **deps:** update all non-major dependencies to v2.18.2 in go.mod ([#229](https://github.com/corazawaf/coraza-spoa/issues/229)) ([581a429](https://github.com/corazawaf/coraza-spoa/commit/581a429be6e556291afb8e6e3261c5b2962786d5))
* **deps:** update all non-major dependencies to v2.18.3 in go.mod ([#231](https://github.com/corazawaf/coraza-spoa/issues/231)) ([fbe673b](https://github.com/corazawaf/coraza-spoa/commit/fbe673bbf258eb0bb37a512ce335562be9dc0f08))
* **deps:** update github.com/magefile/mage digest to 32e0107 ([#141](https://github.com/corazawaf/coraza-spoa/issues/141)) ([543600d](https://github.com/corazawaf/coraza-spoa/commit/543600d94a5f331786a84c00a99da17a37abad09))
* **deps:** update github.com/magefile/mage digest to 78acbaf in go.mod ([#232](https://github.com/corazawaf/coraza-spoa/issues/232)) ([7acc427](https://github.com/corazawaf/coraza-spoa/commit/7acc427f246bdb469aaba9fa75ce69ca7c660286))
* **deps:** update module github.com/corazawaf/coraza-coreruleset/v4 to v4.14.0 in go.mod ([#218](https://github.com/corazawaf/coraza-spoa/issues/218)) ([6933218](https://github.com/corazawaf/coraza-spoa/commit/6933218a419f34996d3c6e83fdae1a8ce27360bf))
* **deps:** update module github.com/corazawaf/coraza-coreruleset/v4 to v4.15.0 in go.mod ([#236](https://github.com/corazawaf/coraza-spoa/issues/236)) ([72f72ea](https://github.com/corazawaf/coraza-spoa/commit/72f72ea27c7e202386e2bca2acd85321bfaa8acb))
* **deps:** update module github.com/corazawaf/coraza/v3 to v3.2.2 ([#131](https://github.com/corazawaf/coraza-spoa/issues/131)) ([de7faf4](https://github.com/corazawaf/coraza-spoa/commit/de7faf458f041a24b1dc9c391bc7d6a9d4ea1caa))
* **deps:** update module github.com/corazawaf/coraza/v3 to v3.3.0 ([#154](https://github.com/corazawaf/coraza-spoa/issues/154)) ([87d7dde](https://github.com/corazawaf/coraza-spoa/commit/87d7dde4fa95dc03a5c7aa5cb549c94943a33024))
* **deps:** update module github.com/corazawaf/coraza/v3 to v3.3.2 ([7bb4c86](https://github.com/corazawaf/coraza-spoa/commit/7bb4c86ee715ded8e28c5fd23093a4dcb704148b))
* **deps:** update module github.com/corazawaf/coraza/v3 to v3.3.3 [security] ([39a02d6](https://github.com/corazawaf/coraza-spoa/commit/39a02d68bd636a106859f2b6702268cb7d393a9b))
* **deps:** update module github.com/dropmorepackets/haproxy-go to v0.0.6 in go.mod ([735c7af](https://github.com/corazawaf/coraza-spoa/commit/735c7afb042e89d16d1c11922fae790210560e3a))
* **deps:** update module github.com/dropmorepackets/haproxy-go to v0.0.7 in go.mod ([#226](https://github.com/corazawaf/coraza-spoa/issues/226)) ([5aa72f0](https://github.com/corazawaf/coraza-spoa/commit/5aa72f0f3d3951cfa520d4545782c6402e9d43b0))
* **deps:** update module github.com/mccutchen/go-httpbin/v2 to v2.16.0 ([#172](https://github.com/corazawaf/coraza-spoa/issues/172)) ([b0e8fdc](https://github.com/corazawaf/coraza-spoa/commit/b0e8fdc1c7d4c9c119b24ab2cf5598a4ffd5a3b9))
* **deps:** update module github.com/pires/go-proxyproto to v0.8.0 ([#119](https://github.com/corazawaf/coraza-spoa/issues/119)) ([1046c72](https://github.com/corazawaf/coraza-spoa/commit/1046c725b17f056eae5e7e3334b357ac06be4662))
* **deps:** update module github.com/rs/zerolog to v1.34.0 in go.mod ([#202](https://github.com/corazawaf/coraza-spoa/issues/202)) ([cc7b577](https://github.com/corazawaf/coraza-spoa/commit/cc7b5772da1c203a9aa8f43d696c5b348b4f1e3c))
* renovate config ([6e33b60](https://github.com/corazawaf/coraza-spoa/commit/6e33b6016b87248e339e76620d980b95258f1e9e))
* revert golang major upgrade ([3bfad4f](https://github.com/corazawaf/coraza-spoa/commit/3bfad4f53b166be1c1711e6d6510e3d0f275ab77))
* run mage lint ([7321cc4](https://github.com/corazawaf/coraza-spoa/commit/7321cc460c8297e4eb03d66aaabf1a60495eee7c))


### Miscellaneous Chores

* release 0.2.0 ([#239](https://github.com/corazawaf/coraza-spoa/issues/239)) ([e9ce67e](https://github.com/corazawaf/coraza-spoa/commit/e9ce67e2b246de124b8dc0debefa352375ce284a))

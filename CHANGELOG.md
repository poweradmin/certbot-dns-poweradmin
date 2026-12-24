# Changelog

## [0.4.1](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.4.0...v0.4.1) (2026-12-24)


### Documentation

* add 0.4.x to the version compatibility table ([221e6fd](https://github.com/poweradmin/certbot-dns-poweradmin/commit/221e6fd08ee79891409b818906cb3b6ae9de8a88))
* add 0.4.x to the version compatibility table ([edc51b5](https://github.com/poweradmin/certbot-dns-poweradmin/commit/edc51b538ff1b34e8b046422e8ab381abf622bfb))
* add 0.4.x to the version compatibility table ([#86](https://github.com/poweradmin/certbot-dns-poweradmin/issues/86)) ([221e6fd](https://github.com/poweradmin/certbot-dns-poweradmin/commit/221e6fd08ee79891409b818906cb3b6ae9de8a88))

## [0.4.0](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.3.3...v0.4.0) (2026-12-06)


### ⚠ BREAKING CHANGES

* refuse a plain HTTP API URL outside loopback unless dns_poweradmin_allow_insecure_http is set

### Features

* refuse a plain HTTP API URL outside loopback unless dns_poweradmin_allow_insecure_http is set ([d6b0f75](https://github.com/poweradmin/certbot-dns-poweradmin/commit/d6b0f750875c3a4c7fb5af6c226c33937609f9fb))

## [0.3.3](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.3.2...v0.3.3) (2026-11-20)


### Documentation

* update release process for trusted publishing and app token ([8bd0175](https://github.com/poweradmin/certbot-dns-poweradmin/commit/8bd01752f62d83d34fc940c2e4b29a881b184fe5))

## [0.3.2](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.3.1...v0.3.2) (2026-11-20)


### Bug Fixes

* reject credentials in the API URL, warn on plain HTTP and fetch only TXT records ([8cdf4ab](https://github.com/poweradmin/certbot-dns-poweradmin/commit/8cdf4abcc44920c43d9e3af7c628d1b72f46d733))


### Documentation

* create the credentials file with mode 600 and note API URL checks ([a52bf41](https://github.com/poweradmin/certbot-dns-poweradmin/commit/a52bf417e438f1badf3ac939e927724c479b3694))

## [0.3.1](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.3.0...v0.3.1) (2026-11-02)


### Dependency Updates

* raise urllib3 dev minimum to 2.8.0 ([527f35a](https://github.com/poweradmin/certbot-dns-poweradmin/commit/527f35a726d6566697877cc4b7354a935ee0e13f))

## [0.3.0](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.2.8...v0.3.0) (2026-10-31)


### ⚠ BREAKING CHANGES

* drop API v1 support

### Features

* drop API v1 support ([8ee7cb1](https://github.com/poweradmin/certbot-dns-poweradmin/commit/8ee7cb1fb694464e60ad6cc907fa1189855aca91))

## [0.2.8](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.2.7...v0.2.8) (2026-10-30)


### Dependency Updates

* raise certbot and acme to 5.9.0 and requests to 2.34.2 ([20468a6](https://github.com/poweradmin/certbot-dns-poweradmin/commit/20468a63e7f039f789931a1bde1c4a5e1124fe47))

## [0.2.7](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.2.6...v0.2.7) (2026-10-20)


### Features

* warn that API v1 is deprecated and report 410 Gone from Poweradmin 4.5.0 clearly ([f3c97cd](https://github.com/poweradmin/certbot-dns-poweradmin/commit/f3c97cd5569e5308ab7fd5d37830fc25af08c5e8))
* warn that API v1 is deprecated and report 410 Gone from Poweradmin 4.5.0 clearly (closes [#62](https://github.com/poweradmin/certbot-dns-poweradmin/issues/62)) ([91d85e3](https://github.com/poweradmin/certbot-dns-poweradmin/commit/91d85e3edd8b4379f31bd1544530916922176b8c))


### Documentation

* add Poweradmin 4.5.x to the compatibility table and mark API v1 as deprecated ([3a27fac](https://github.com/poweradmin/certbot-dns-poweradmin/commit/3a27face2ff65ffd03778ee89171b00eab43074d))

## [0.2.6](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.2.5...v0.2.6) (2026-07-26)


### Documentation

* extend compatibility table to Poweradmin 4.4.x ([57710d8](https://github.com/poweradmin/certbot-dns-poweradmin/commit/57710d89ced4b0d9632c6d5bc17807071cfe9f71))

## [0.2.5](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.2.4...v0.2.5) (2026-07-09)


### Bug Fixes

* sanitize server-supplied record name before logging disabled records ([45e15d2](https://github.com/poweradmin/certbot-dns-poweradmin/commit/45e15d2302bad503d245d15759dbcdfbf05844a2))

## [0.2.4](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.2.3...v0.2.4) (2026-07-09)


### Bug Fixes

* sanitize redirect Location and reason phrase in errors, reject API keys with whitespace/line breaks ([fd78639](https://github.com/poweradmin/certbot-dns-poweradmin/commit/fd7863945f4872a917b76a0ad3843dba98f321ba))

## [0.2.3](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.2.2...v0.2.3) (2026-07-06)


### Bug Fixes

* quote TXT content for API v1, add timeouts, harden response parsing and error reporting ([310e97f](https://github.com/poweradmin/certbot-dns-poweradmin/commit/310e97fc26fab6ea4ee3f0fba6553619e61741ff))
* reject query/fragment in API URL, accept uppercase api_version, skip boolean zone IDs ([dad6e36](https://github.com/poweradmin/certbot-dns-poweradmin/commit/dad6e361d486734736f215db21ce06f1645c88f2))
* reject redirects and bad API URLs, skip disabled records, encode record IDs, close session ([6bc1b97](https://github.com/poweradmin/certbot-dns-poweradmin/commit/6bc1b974e5d33cea2ebd91ae0170335e291ac2dd))
* skip unusable record IDs, escape embedded quotes in TXT content, truncate long API error hints ([a047217](https://github.com/poweradmin/certbot-dns-poweradmin/commit/a047217c6ce1c3096123d375c0e54004ddcaad74))
* strip control chars from API error hints, validate pre-quoted TXT content, close client after cleanup, distinct 304 error ([8b00f81](https://github.com/poweradmin/certbot-dns-poweradmin/commit/8b00f81e92521aa4cedb09869da4be54f2f3627c))


### Documentation

* update compatibility table and API URL troubleshooting in README ([d39650f](https://github.com/poweradmin/certbot-dns-poweradmin/commit/d39650fe30b8af4c98c377377db7187c9e2f7e05))

## [0.2.2](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.2.1...v0.2.2) (2026-05-30)


### Bug Fixes

* distinguish API HTTP errors from not-found in lookups ([30dbe54](https://github.com/poweradmin/certbot-dns-poweradmin/commit/30dbe54239b8c2cd5777fe35ca379d693421f447))
* distinguish API HTTP errors from not-found in zone/record lookups ([beefe4d](https://github.com/poweradmin/certbot-dns-poweradmin/commit/beefe4def76b0b193d811200a09c7c429f18c4aa))

## [0.2.1](https://github.com/poweradmin/certbot-dns-poweradmin/compare/v0.2.0...v0.2.1) (2026-05-10)


### Security

* bump `requests` to 2.33.1, `urllib3` to 2.7.0, `pyopenssl` to 26.2.0 to address CWE-120 (pyopenssl buffer overflow), CWE-377 (requests insecure temp file), CWE-770 / CWE-409 (urllib3 resource exhaustion / data amplification) ([1148295](https://github.com/poweradmin/certbot-dns-poweradmin/commit/114829569f571c9ecd0645294c6b773312b12e71))

# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

As this is an unoficial fork, no actual Gems are released for any version.

## [Unreleased]

### Added
- support for OmniAuth 2 (`>= 1.1, < 3.0`)
- the nonce is also stored in a `SameSite=None; Secure` cookie over HTTPS, so
  that the cross-site `form_post` callback still finds it when the browser
  drops a `SameSite=Lax` session cookie

### Fixed
- the ID token issuer and audience are now actually verified: they were passed
  to the JWT library under string keys, which jwt 2.x ignores
- multi-tenant issuer templates (`{tenantid}`) are matched against the
  token's `tid` claim
- a callback is rejected when neither the token nor the browser carries a nonce

### Changed
- the `jwt` dependency is widened to `>= 2.7, < 3`
- ID tokens must carry the `iss`, `aud`, `sub`, `exp`, `iat` and `nbf` claims
- a discovery document without an `issuer` raises instead of skipping the
  issuer check
- a `JWT::DecodeError` raised by the application's own callback is no longer
  turned into a `400 Invalid ID token` response

## [1.2.1] - 2020-04-06

### Added
- fallback to preferred\_username for info[:email]

## [1.2.0]

### Changed
- requests the profile scope in addition to the openid scope by default
- updated JWT to ~> 2.2.0

## [1.1.0] - 2019-01-05

### Added
- Support for the Azure v2.0 AD openidconnect endpoint
- option to run a single provider for multiple AD tenants
- support for password reset requests

### Changed
- Updated JWT dependency to ~> 2.0

### Fixed
- use a configured on\_failure error handler instead of always raising
  exceptions in callback\_phase



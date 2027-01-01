# Biscuit Java CHANGELOG

Changes below are listed from the pull requests merged to `main` since `4.0.1`.

## Unreleased (5.0.0)

### Breaking changes

* `Authorizer` is now immutable. Facts, rules, checks and policies are added through the new `AuthorizerBuilder`, which produces an `Authorizer`; fact generation only runs once, when it is built ([#164](https://github.com/eclipse-biscuit/biscuit-java/pull/164)).
* `Serializable` is no longer implemented by the library's classes ([#161](https://github.com/eclipse-biscuit/biscuit-java/pull/161)).
* `StepBudget.step()` now throws when the budget is exceeded, and `Combinator` yields an error instead of failing silently ([#162](https://github.com/eclipse-biscuit/biscuit-java/pull/162)).

### Features

* Add a `maxSteps` limit to `RunLimits`, enforced with a step counter carried by the `Authorizer` and aligned with `biscuit-rust` ([#153](https://github.com/eclipse-biscuit/biscuit-java/pull/153), [#162](https://github.com/eclipse-biscuit/biscuit-java/pull/162)).
* Add deserialization limits, as in the Rust and Swift implementations ([#167](https://github.com/eclipse-biscuit/biscuit-java/pull/167)).
* Add support for external functions (FFI) in Datalog expressions ([#172](https://github.com/eclipse-biscuit/biscuit-java/pull/172)).
* Add support for `secp384r1` (P-384) keys and signatures ([#170](https://github.com/eclipse-biscuit/biscuit-java/pull/170)).
* Include alternate ECDSA signatures in the revocation identifiers ([#169](https://github.com/eclipse-biscuit/biscuit-java/pull/169)).
* Update the samples tests to the latest `schema.proto`, elapsed steps, symbol table loading, closure steps and new samples serialization ([#168](https://github.com/eclipse-biscuit/biscuit-java/pull/168)); skip the `test035_ffi` sample test and sync `samples.json` ([#173](https://github.com/eclipse-biscuit/biscuit-java/pull/173)).

### Fixes

* Resolve third-party block-level `trusting` scopes against the block's own public key table instead of the token's ([#156](https://github.com/eclipse-biscuit/biscuit-java/pull/156)).
* Use the correct minimum ECDSA signature size, so valid tokens with short DER signatures are no longer rejected ([#158](https://github.com/eclipse-biscuit/biscuit-java/pull/158)).
* Throw an error when an operation expecting a closure is not given one, instead of deferring the failure ([#163](https://github.com/eclipse-biscuit/biscuit-java/pull/163)).

### Performance

* Look up facts by predicate name and arity in constant time instead of iterating over all facts ([#157](https://github.com/eclipse-biscuit/biscuit-java/pull/157)).

### Build, CI and dependencies

* Move to `ascopes` and Java 17 for building ([#165](https://github.com/eclipse-biscuit/biscuit-java/pull/165)).
* Add a CI check of the dependencies' licenses with Eclipse Dash ([#174](https://github.com/eclipse-biscuit/biscuit-java/pull/174)).
* Bump the Maven plugins and dependencies ([#175](https://github.com/eclipse-biscuit/biscuit-java/pull/175)), including `testcontainers` ([#159](https://github.com/eclipse-biscuit/biscuit-java/pull/159)).
* Fix a formatting error ([#160](https://github.com/eclipse-biscuit/biscuit-java/pull/160)).

## v5.0.0-ALPHA-1

* Fix the namespace and add the missing metadata in the `pom.xml` ([#154](https://github.com/eclipse-biscuit/biscuit-java/pull/154)).
* Update `RELEASE.md` to remove `versionBackup` ([#155](https://github.com/eclipse-biscuit/biscuit-java/pull/155)).

## v5.0.0-ALPHA-0

### Breaking changes

* The package `org.biscuitsec.biscuit` is renamed `org.eclipse.biscuit`, with the Eclipse copyright headers and the new Maven coordinates ([#117](https://github.com/eclipse-biscuit/biscuit-java/pull/117)).
* `ed25519-java` is removed, Ed25519 now relies on Bouncy Castle ([#118](https://github.com/eclipse-biscuit/biscuit-java/pull/118)).
* Introduce the `Signer` interface to support remote signers ([#113](https://github.com/eclipse-biscuit/biscuit-java/pull/113)).
* The legacy `attenuate` method is now private, as it does not handle symbols correctly ([#122](https://github.com/eclipse-biscuit/biscuit-java/pull/122)).
* `gson` is replaced with `jackson`, and `vavr` is removed in favor of built-in and custom types ([#130](https://github.com/eclipse-biscuit/biscuit-java/pull/130)).
* The library is split into `biscuit` and `biscuit-core` modules. Existing users keep depending on `biscuit`; crypto and regex implementations can be replaced through `ServiceLoader`. ECDSA is now deterministic by default ([#139](https://github.com/eclipse-biscuit/biscuit-java/pull/139), [#135](https://github.com/eclipse-biscuit/biscuit-java/pull/135)).
* `UnverifiedBiscuit` no longer caches revocation identifiers ([#124](https://github.com/eclipse-biscuit/biscuit-java/pull/124)).
* Datalog syntax and semantics are updated to Biscuit 3.3: sets use braces, strict equality `===` / `!==`, lazy `||` / `&&`, `reject if` checks, null, array and map terms, closures, and the `type_of`, `get`, `any`, `all` and `try_or` operations. `Op.Value` and `Expression.Value` are removed, `Term` now extends `Op` and `Expression` ([#137](https://github.com/eclipse-biscuit/biscuit-java/pull/137)).

### Features

* Add support for ECDSA `secp256r1` keys and signatures ([#108](https://github.com/eclipse-biscuit/biscuit-java/pull/108)).
* Add support for V1 third-party blocks, alongside V0 ([#126](https://github.com/eclipse-biscuit/biscuit-java/pull/126)).
* Add support for injecting alternate crypto providers ([#129](https://github.com/eclipse-biscuit/biscuit-java/pull/129)).
* Add `Authorizer.addDatalog` and `Parser.datalogComponents` to parse Datalog components from a string ([#120](https://github.com/eclipse-biscuit/biscuit-java/pull/120)).
* Add policies to the `Authorizer` `formatWorld` output ([#123](https://github.com/eclipse-biscuit/biscuit-java/pull/123)).
* Add external key accessors to `UnverifiedBiscuit` ([#124](https://github.com/eclipse-biscuit/biscuit-java/pull/124)).
* Allow reading the blocks of a token (read-only) ([#138](https://github.com/eclipse-biscuit/biscuit-java/pull/138)).
* Add `addRule()` to the builders, with optional rule validation ([#136](https://github.com/eclipse-biscuit/biscuit-java/pull/136)).
* Stop swallowing errors in `Rule.apply`; errors and non-boolean results are now reported through the stream ([#146](https://github.com/eclipse-biscuit/biscuit-java/pull/146)).

### Fixes

* Fix the deserialization of the root key id ([#112](https://github.com/eclipse-biscuit/biscuit-java/pull/112)).
* Fix the algorithm type of the proof ([#124](https://github.com/eclipse-biscuit/biscuit-java/pull/124)).
* Do not recreate the Bouncy Castle provider every time, a significant performance improvement ([#125](https://github.com/eclipse-biscuit/biscuit-java/pull/125)).
* Make the builder run rule validation so that malformed rule heads in checks are reported ([#136](https://github.com/eclipse-biscuit/biscuit-java/pull/136)).
* `!=` on booleans now performs an inequality check ([#131](https://github.com/eclipse-biscuit/biscuit-java/pull/131)).
* Ensure the `secp256r1` key bytes always have the correct size ([#134](https://github.com/eclipse-biscuit/biscuit-java/pull/134)).
* Compare `bytes` by value instead of by reference ([#145](https://github.com/eclipse-biscuit/biscuit-java/pull/145)).
* Fix `RuleSet` hashing `TrustedOrigin` by identity and attempting to add to an immutable list ([#143](https://github.com/eclipse-biscuit/biscuit-java/pull/143)).

### Build, CI, documentation and dependencies

* Formatting and style: Spotless with `google-java-format` ([#114](https://github.com/eclipse-biscuit/biscuit-java/pull/114)), Checkstyle migration to Google format ([#116](https://github.com/eclipse-biscuit/biscuit-java/pull/116)), re-apply Spotless ([#127](https://github.com/eclipse-biscuit/biscuit-java/pull/127)), add a Spotless check ([#128](https://github.com/eclipse-biscuit/biscuit-java/pull/128)), apply IntelliJ code cleanup suggestions ([#144](https://github.com/eclipse-biscuit/biscuit-java/pull/144)) and restore the build afterwards ([#147](https://github.com/eclipse-biscuit/biscuit-java/pull/147)).
* GitHub Actions: adapt to the `master` to `main` branch rename ([#115](https://github.com/eclipse-biscuit/biscuit-java/pull/115)), add a snapshot publication ([#150](https://github.com/eclipse-biscuit/biscuit-java/pull/150)), then remove it and enable `autoPublish` ([#152](https://github.com/eclipse-biscuit/biscuit-java/pull/152)).
* Switch the project version to `5.0.0-SNAPSHOT` ([#149](https://github.com/eclipse-biscuit/biscuit-java/pull/149)) and pin `central-publishing-maven` to 0.12.0 ([#151](https://github.com/eclipse-biscuit/biscuit-java/pull/151)).
* Reduce the third-party dependencies ([#130](https://github.com/eclipse-biscuit/biscuit-java/pull/130)) and bump `bcprov-jdk18on` from 1.80 to 1.84 ([#140](https://github.com/eclipse-biscuit/biscuit-java/pull/140)).
* Make `AuthorizerTest` use 500ms run limits to remove flakiness ([#133](https://github.com/eclipse-biscuit/biscuit-java/pull/133)).
* Add `SECURITY.md` ([#142](https://github.com/eclipse-biscuit/biscuit-java/pull/142)).

## v4.0.1

* Bump `protobuf-java` from 3.25.0 to 3.25.5 ([#107](https://github.com/eclipse-biscuit/biscuit-java/pull/107)).

## v4.0.0

### Breaking changes

* Third-party blocks: public keys are no longer shared through `publicKeyToBlockId` and the token's key list. Each block carries its own public keys, the public key list is moved out of third-party block requests, and the `Authorizer` now translates facts and rules of every block in `update_on_token`. This fixes a scoping issue with third-party blocks and changes the serialization of third-party block requests (merged from a private fork, as a security fix).
* The builder API no longer manipulates symbol tables. Builder types only contain other builder types, and the conversion with the symbol table is done when calling `build()`, as in the Rust implementation. Some public functions that could produce invalid symbol tables are removed, and some parser precedence issues are fixed ([#103](https://github.com/eclipse-biscuit/biscuit-java/pull/103)).
* The Datalog `length` on strings now returns the number of bytes of the UTF-8 representation, following the specification change ([#105](https://github.com/eclipse-biscuit/biscuit-java/pull/105)).

### Features

* Add the creation of third-party blocks ([#104](https://github.com/eclipse-biscuit/biscuit-java/pull/104)).
* Parser fixes and API usability improvements ([#94](https://github.com/eclipse-biscuit/biscuit-java/pull/94)).

### Build, CI and dependencies

* Update the samples tests ([#102](https://github.com/eclipse-biscuit/biscuit-java/pull/102)).
* Use a different Surefire reporter ([#95](https://github.com/eclipse-biscuit/biscuit-java/pull/95)).
* Cleanup code ([#92](https://github.com/eclipse-biscuit/biscuit-java/pull/92)).
* Use `protobuf-maven-plugin`, so `protoc` no longer needs to be installed manually ([#89](https://github.com/eclipse-biscuit/biscuit-java/pull/89)), and ignore IntelliJ configuration files and the build directory in Git ([#90](https://github.com/eclipse-biscuit/biscuit-java/pull/90)).
* Set up the Maven `settings.xml` through GitHub Actions for publication ([#106](https://github.com/eclipse-biscuit/biscuit-java/pull/106)).

## v3.0.2

* Add the block external signature in the serialization ([#86](https://github.com/eclipse-biscuit/biscuit-java/pull/86)).
* Fix the missing separator between `minimum` and `maximum` in the block version error message ([#85](https://github.com/eclipse-biscuit/biscuit-java/pull/85)).

## v3.0.1

* Remove debug logs ([#84](https://github.com/eclipse-biscuit/biscuit-java/pull/84)).

## v3.0.0

### Breaking changes

* The package `com.clevercloud.biscuit` is renamed `org.biscuitsec.biscuit` ([#77](https://github.com/eclipse-biscuit/biscuit-java/pull/77)).
* Integer overflows in expressions now raise an error instead of wrapping around ([#82](https://github.com/eclipse-biscuit/biscuit-java/pull/82)).
* The protobuf schema is updated to the new Biscuit version and the samples format is updated ([#75](https://github.com/eclipse-biscuit/biscuit-java/pull/75), [#81](https://github.com/eclipse-biscuit/biscuit-java/pull/81)).

### Features

* Add support for third-party blocks: scope serialization, public key interning, parsing and printing of public keys and scopes, scope evaluation in Datalog, and third-party block serialization, signature verification and authorization ([#76](https://github.com/eclipse-biscuit/biscuit-java/pull/76)).
* Add the `check all` syntax ([#75](https://github.com/eclipse-biscuit/biscuit-java/pull/75)).
* Add the new expression operations `!=`, `&`, `|` and `^`, and check the block version depending on feature usage ([#75](https://github.com/eclipse-biscuit/biscuit-java/pull/75)).
* Reject free variables in expressions ([#75](https://github.com/eclipse-biscuit/biscuit-java/pull/75)).
* Extend the JSON samples testing and fix the sample tests ([#75](https://github.com/eclipse-biscuit/biscuit-java/pull/75), [#78](https://github.com/eclipse-biscuit/biscuit-java/pull/78)).
* Move the release instructions to their own file.

### Fixes and cleanups

* `Error.Parser.toJson` now returns errors ([#72](https://github.com/eclipse-biscuit/biscuit-java/pull/72)).
* Reuse `hexStringToByteArray` in `TokenSignature` ([#73](https://github.com/eclipse-biscuit/biscuit-java/pull/73)) and remove dead code in `ExpressionParser` ([#74](https://github.com/eclipse-biscuit/biscuit-java/pull/74)).

## v2.4.0

* Public `make` methods no longer use `vavr` `Option`, so `vavr` is not forced onto the library's users ([#67](https://github.com/eclipse-biscuit/biscuit-java/pull/67)).
* Update the description in `pom.xml` ([#68](https://github.com/eclipse-biscuit/biscuit-java/pull/68)).
* Add a test showing that facts can be retrieved from the `Authorizer` ([#70](https://github.com/eclipse-biscuit/biscuit-java/pull/70)).

## v2.3.1

* Add support for the root key id ([#55](https://github.com/eclipse-biscuit/biscuit-java/pull/55)).
* Update the package name and URL in `README.md` and `pom.xml`.
* Deprecate `Biscuit.make` without a root key id.

## v2.3.0

* Enable adding policies as objects to the `Authorizer`, instead of only as strings ([#52](https://github.com/eclipse-biscuit/biscuit-java/pull/52)).

## v2.2.1

* Authorize colons and digits in the parser ([#49](https://github.com/eclipse-biscuit/biscuit-java/pull/49)).
* Bump `protobuf-java` from 3.16.1 to 3.16.3 ([#50](https://github.com/eclipse-biscuit/biscuit-java/pull/50)).

## v2.2.0

* Fix the block version check and update the samples ([#45](https://github.com/eclipse-biscuit/biscuit-java/pull/45)).

## v2.1.0 [Implements Biscuit 2.0 BREAKING CHANGES](https://www.biscuitsec.org/blog/new-v2-breaking-changes/)

### introduce new symbols and symbols' offset

In order to reduce the token serialized size. The news symbols have been added:

```txt
"read",
"write",
"resource",
"operation",
"right",
"time",
"role",
"owner",
"tenant",
"namespace",
"user",
"team",
"service",
"admin",
"email",
"group",
"member",
"ip_address",
"client",
"client_ip",
"domain",
"path",
"version",
"cluster",
"node",
"hostname",
"nonce",
"query"
```

These are the defaultSymbols provided in each Biscuit implementation. An offset has been created for the custom symbols starting at index 1024. This enable Biscuit spec to add default symbols without breaking existing tokens using `v2.1.0+`.

### introduce `UnverifiedBiscuit`

It provides tooling on token like attenuation without creating a `Biscuit` as Biscuit creation checks the token signatures which requires public key.

### introduce `AuthorizedWorld`

`Authorizer.authorize()` returns the `AuthorizedWorld` which has a `queryAll` method to fetch facts matching a rule and query the `AuthorizedWorld`.

### common usage

Considering a Base64 `RFC4648_URLSAFE` token,

* parse it as `UnverifiedBiscuit unverifiedBiscuit`;
* verify its signatures using and create `Biscuit` using `Biscuit biscuit = unverifiedBiscuit.verify(publicKey)`;
* create `Authorizer` from `biscuit` using `Authorizer authorizer = biscuit.authorizer()`;
* add context to authorize the token (facts, rules, checks);
* authorize using `Tuple2<Long, AuthorizedWorld> authorizedResult = authorizer.authorize()`.

## v2.0.0

[See the specifications breaking change](https://www.biscuitsec.org/blog/new-v2-breaking-changes/).

# Contributing to async-opcua

We are happy to accept contributions in the form of bug reports, pull requests, and feature requests. This document provides guidance about what kind of requests to make, and how to get your contributions accepted.

## Bug reports

We use github exclusively for communication. If you find a bug, create a public github issue containing the following:

 - What erroneous behavior you observe.
 - Any logs, error messages, or similar.
 - Ideally, a reduced runnable example reproducing the issue.

If you wish to help further a proposed fix is also helpful. If the fix is straight-forward it would likely be accepted in the form of a PR, but if you are less certain feel free to make an issue first to get feedback on the shape of the solution.

For security issues, see SECURITY.md. We accept private security advisories as well as public issues.

## Feature requests

OPC-UA is a very large standard. We cannot accept every possible feature, as the library would become impractically large. When making a feature request, it is more likely to be denied if it falls outside of the following areas:

 - Anything that is well-grounded in any of the core (non-companion) standards. The more niche or outside of the core standard a feature is, the more discussion an implementation will take, but in principle it is something we're open to accept.
 - Tooling that makes it easier to implement companion-standard features, such as better tools for information modelling.
 - Ease-of-use features, within reason. Good ideas or suggestions for making the library easier to use correctly are welcome.

We are less likely to accept:

 - Features that are very niche and that the current implementation does not prevent implementing yourself.
 - Deprecated features. If you make a well-structured PR yourself implementing a deprecated feature in the standard we _may_ accept it, but deprecation is the mechanism the standard uses to get rid of old features.
 - Workaround for broken servers. There are many broken servers out there, and we are generally open for suggestions that increase the flexibility in the tooling to work with broken or non-compliant servers, but we'd prefer to avoid too many features specifically built to make dealing with non-compliant servers, because this is an infinitely deep rabbit-hole.

## Running the test suite

`async-opcua` is a pure rust library, and has no external dependencies except what the rust standard library uses. You will, of course, need a recent rust compiler, but the tests can be run with just

```
cargo test
```

The external test-suite tests against the UA-.NET Standard OPC-UA library from OPCFoundation. You will need a recent dotnet version to build the server, then run them with:

```
dotnet build
cargo run --bin external-tests
```

## Before making a PR

Before making a PR, you should do the following:

 - Make sure the test-suite passes. If you've made changes to core functionality, make sure the external tests also pass. See above.
 - Make sure `cargo clippy` is clean.
 - If you've made changes to codegen, regenerate generated code with `cargo run --bin async-opcua-codegen -- code_gen_config.yml` and `cargo run --bin async-opcua-codegen -- samples/custom-codegen/code_gen_config.yml`.
 - Make sure `cargo fmt --all` is clean.

In the PR itself you should:

 - Describe what changes the PR makes and why.
 - Note any breaking changes.

## Conduct

All contributors are required to follow the [Rust Code of Conduct](https://rust-lang.org/policies/code-of-conduct/).

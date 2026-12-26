# OpenID Federation

[![QA](https://github.com/impierce/openid-federation/actions/workflows/qa.yml/badge.svg)](https://github.com/impierce/openid-federation/actions/workflows/qa.yml)
[![Audit](https://github.com/impierce/openid-federation/actions/workflows/audit.yml/badge.svg)](https://github.com/impierce/openid-federation/actions/workflows/audit.yml)
[![Coverage](https://codecov.io/gh/impierce/openid-federation/graph/badge.svg)](https://codecov.io/gh/impierce/openid-federation)
[![crates.io](https://img.shields.io/crates/v/openid-federation.svg)](https://crates.io/crates/openid-federation)
[![docs.rs](https://img.shields.io/docsrs/openid-federation)](https://docs.rs/openid-federation)
[![License](https://img.shields.io/crates/l/openid-federation.svg)](https://github.com/impierce/openid-federation/blob/HEAD/LICENSE)

A Rust implementation of the OpenID Federation 1.0 standard.

This library provides comprehensive support for OpenID Federation, enabling the creation of trust relationships between OpenID Connect providers and relying parties through a federation of trust anchors.

## Features

- **Subordinate Statements and Entity Configurations**: Create and validate federation subordinate statements and entity configurations
- **Trust Chain Management**: Build and validate trust chains for federation entities
- **JWT Processing**: Sign and verify JWTs with federation-specific extensions
- **Metadata Handling**: Support for all entity types (Federation Entity, OpenID Provider, Relying Party, etc.)
- **Policy Operators**: Implementation of federation metadata policy operators
- **HTTP Client**: Built-in client for fetching entity configurations and statements
- **Comprehensive Validation**: Full validation of subordinate statements, entity configurations, trust chains, and metadata

## Quick Start

Add this to your `Cargo.toml`:

```toml
[dependencies]
openid-federation = "0.5"
jsonwebtoken = { version = "12.0", default-features = false, features = ["aws_lc_rs"] }
```

The crate signs and verifies with [`jsonwebtoken`](https://docs.rs/jsonwebtoken) but leaves its crypto backend to the application.
Enable exactly one of its `aws_lc_rs` and `rust_crypto` features, as above, or install a provider with `jsonwebtoken::crypto::CryptoProvider::install_default` at startup. Without an installed provider, signing and verifying panic when neither or both features are enabled.

### Basic Usage

```rust
use openid_federation::{
    EntityConfiguration, EntityId, SubordinateStatement, JwkSet, FederationEntityMetadata,
    EntityMetadata, TrustChain
};
use time::{Duration, OffsetDateTime};
use url::Url;

// Create an entity configuration
let entity_id = EntityId::parse("https://example.com")?;
let jwks = JwkSet::new();
let exp = (OffsetDateTime::now_utc() + Duration::hours(24)).unix_timestamp();
let iat = OffsetDateTime::now_utc().unix_timestamp();

let mut config = EntityConfiguration::new(entity_id, jwks, exp, iat);

// Add metadata
let mut metadata = EntityMetadata::new();
metadata.federation_entity = Some(FederationEntityMetadata {
    organization_name: Some("Example Organization".to_string()),
    organization_uri: Some(Url::parse("https://example.com")?),
    ..Default::default()
});

// A statement's `metadata` claim may be partial, so it is a `StatementMetadata`.
config = config.with_metadata(metadata.try_into()?);

// Create and validate trust chains. The second argument lists the extension claims the
// application understands, which statements may mark critical in `crit` (none here).
let trust_chain = TrustChain::try_new(
    vec![
        "entity_config_jwt".to_string(),
        "intermediate_statement_jwt".to_string(),
        "trust_anchor_config_jwt".to_string(),
    ],
    &[],
);

```

### HTTP Client Usage

```rust
use openid_federation::{EntityId, FederationClient, UrlValidator};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = FederationClient::new();
    let entity_id = EntityId::parse("https://example.com")?;

    // Validate entity ID
    UrlValidator::validate_entity_id(entity_id.as_url())?;

    // Fetch entity configuration
    let config_jwt = client.fetch_entity_configuration(&entity_id).await?;
    println!("Fetched entity configuration: {}", config_jwt);

    Ok(())
}
```

## Standards Compliance

This implementation follows the OpenID Federation 1.0 specification (draft 43) and includes:

- Subordinate Statement format and validation
- Entity Configuration format and validation
- Trust Chain construction and validation
- Federation metadata policy operators
- Well-known endpoint discovery
- Federation-specific JWT claims and headers
- Comprehensive error handling

## Entity Types Supported

- **Federation Entity**: Core federation infrastructure
- **OpenID Connect Provider**: Identity providers in the federation
- **OpenID Connect Relying Party**: Clients in the federation
- **OAuth Authorization Server**: OAuth 2.0 authorization servers
- **OAuth Protected Resource**: Resource servers
- **OAuth Client**: OAuth 2.0 clients

## Architecture

The library is organized into several key modules:

- `entity`: Subordinate Statement and Entity Configuration structures
- `trust_chain`: Trust chain validation and processing
- `metadata`: All metadata types for different entity kinds
- `jwk`: JSON Web Key and JWK Set utilities
- `jwt`: JWT processing with federation extensions
- `types`: Common types and enums
- `utils`: Utility functions for HTTP, validation, and time handling
- `error`: Comprehensive error types

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the checks CI runs and the pull request conventions, [`docs/DESIGN.md`](docs/DESIGN.md) for the architecture and trust model, and [`docs/FEATURES.md`](docs/FEATURES.md) for what is implemented and what is planned.
Please report vulnerabilities privately, as described in [`SECURITY.md`](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

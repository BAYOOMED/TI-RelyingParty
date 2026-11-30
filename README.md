# Intro
This is a simple OIDC adapter acting as Relying Party in the Gematik OIDC Federation (GesundheitsID) and providing standard OIDC for clients.
Clients use standard OIDC code flow and the adapter translates the request to OIDC federation.
As a result, an id_token is returned with all requested scopes/claims.

If any questions arise, please don’t hesitate to contact BAYOOMED GmbH via info@bayoomed.com. As a full-service DiGA provider, we do not only provide the GesundheitsID implementation, but also ePA connections, penetration tests for your application and much more.


# Quick Start
- Spin up the docker compose file in src directory
- Add entry to your hosts file (/etc/hosts) for _rp_ pointing to _127.0.0.1_ (needed to make the redirects work)
- Navigate to http://localhost:8088/realms/testadapter/account/#/ and click on "sign in"
  -  "Gesundheits-ID Custom Theme" has a fake login button enabled that will issue a (fake) id_token to keycloak

# Notes
- Only Code Flow is supported
- Only confidential clients supported (if you have an app, you can use it anyway, but the client_secret wont be secure...)
- Only scope "oidc" supported for client configuration and must be present in request. The actual scope used to request tokens from federation is configurable
- Usage of PKCE/S256 is mandatory unless PKCE is configured as optional in client configuration (see AuthServerOptions.cs)
- No refresh token supported (for this usecase not needed)
- UserInfo endpoint does not return any additional data. It is implemented because some clients need it to work.
- The returned sub claim is unique for a distinct user (calculated from iss and sub of sec IdP). See "A_23035 - pseudonymes Attribut "sub""
- Besides the requested `urn:telematik:claims:*` and `birthdate` claims, the id_token contains `acr`, `amr`, `urn:telematik:auth:consent` and `urn:telematik:auth:interactive` as received from the sectoral IdP
- The adapter accepts `gematik-ehealth-loa-high` and, in the cases allowed by the specification, `gematik-ehealth-loa-substantial` (consent claim contains `loa-substantial` or `amr` contains `urn:telematik:auth:mEW` / `urn:telematik:auth:sso`). If your application processes data with high protection needs, evaluate `acr` and `amr`
- Re-authentication can be forced with the authorization request parameters `prompt=login` or `max_age=0`; both are forwarded to the sectoral IdP
- Signing key ids (`kid`) are UUID v7. Resolve keys via the JWKS endpoint instead of pinning a `kid`

See discovery document for more information on configuration options.

# Prerequisites
- Request X-Authorization Header value from Gematik to be able to test against Gematik sectorial IdP and add it to environment (see compose file)
- Set your private keys in configuration, deploy and register your IdP with Gematik (dont use the default keys - for obvious reasons...)

# Insurance Selection
See docker compose for an example on how to add additional styles. You can also overwrite the default page by mounting a volume.

## "In App" Insurance Selection
The insurance seletion can be done outside of this project (e.g. inside an app).
For this you have to set the login_hint parameter in the authorization request to the vaule of the selected id retrieved from idp endpoint.

# Docker Compose
The compose file starts the following services:
- OIDC Adapter
- Keycloak (configured to use the adapter as external identity provider)
- Redis (required for environment==production)
- Services to work with OpenTelemetry Tracing, Metrics and Logging

# Configuration
Configuration is done using dotnet appsettings.json files. Individual configuration values can be overwritten using environment variables.
See https://learn.microsoft.com/en-us/aspnet/core/fundamentals/configuration/?view=aspnetcore-10.0#naming-of-environment-variables
For an explanation of configurable settings see the *Options.cs classes in the root directory.

## Required Entity Statement metadata
The adapter validates these settings at startup and refuses to start if they are missing or invalid:

| Setting | Value |
|---|---|
| `OidcFederation:ClientName` | Name of the application. Pattern `^[à-üÀ-Üß\w\ \-\.\+\*\/]{1,128}$` (no `&`) |
| `OidcFederation:OrganizationName` | Name of the organization. Same pattern as `ClientName` |
| `OidcFederation:Keywords` | Must contain a `product_type:<product type approved by gematik>` and a `product_type_version:<approved product type version>` entry |
| `OidcFederation:Contacts` | Must contain the e-mail address for support requests |
| `OidcFederation:DefaultAcrValues` | Optional. If set, only `["gematik-ehealth-loa-high"]` is allowed |
| `OidcFederation:RedirectUris` | Optional (default `{Issuer}/cb`). HTTPS only, no query, fragment or user credentials |

Example using environment variables:
```
OIDCFEDERATION__ORGANIZATIONNAME=My Organization
OIDCFEDERATION__KEYWORDS__0=product_type:<product type>
OIDCFEDERATION__KEYWORDS__1=product_type_version:<version>
OIDCFEDERATION__CONTACTS__0=support@example.com
```

## Key rotation
- Planned rotation of the Entity Statement signing key: configure the new key as `OidcFederation:NextSignPrivKey` at least 24 h before switching `OidcFederation:SignPrivKey` to it. During that time it is published in the Entity Statement and the signed JWKS
- Rotation of the encryption key: keep the old key in `OidcFederation:PreviousEncPrivKeys` until the last Entity Statement / JWKS that published it has expired
- Keys must be rotated after at most 398 days; the adapter refuses to start with older keys
- Key ids (UUID v7) are generated on first use and stored in Redis. Redis data must be persistent, otherwise key ids change and the key age is reset

# Upgrading to gemSpec_IDP_FD 2.2.0
For deployments already aligned with gemSpec_IDP_FD 2.1.0:
- Configure the required Entity Statement metadata (see "Required Entity Statement metadata"). `Keywords` and `Contacts` are new, `OrganizationName` has no default value
- `ClientName` and `OrganizationName` must not contain `&` anymore
- `DefaultAcrValues`, if set, only allows `["gematik-ehealth-loa-high"]`
- The Entity Statement contains `organization_name` (moved from `federation_entity`), `keywords` and `contacts` in `openid_relying_party`
- Client applications: no changes

## Deployments not yet aligned with gemSpec_IDP_FD 2.1.0
Builds from before March 2026 are additionally affected by:
- The `kid` of all keys changes from the JWK thumbprint to UUID v7. This includes the already registered Entity Statement signing key. Clarify with the Federation Master (e.g. in the test environment) before going to production whether the registered key has to be updated, or combine the upgrade with a planned key rotation
- The id_token contains additional claims and `gematik-ehealth-loa-substantial` may be accepted (see "Notes")
- The Entity Statement contains `ti_features_supported`; `default_acr_values` is an array
- Key ids are stored in Redis, Redis data must be persistent (see "Key rotation")

# Limitations & TODOs
- Requirement: A_23042-01 - Verifikation der Certificate Transparency für TLS Verbindungen in die VAU
  - This req is not implemented in code. Instead we use a curated list of ca-certificates when building the container. This is not part of this project.
- Additional security aspects are covered by our infrstructure (using reverse proxy, TLS enforcement, WAF, etc.).
- JWT decryption using ES256 is not possible out of the box using dotnet running on linux. Therefore jose-jwt https://github.com/dvsekhvalnov/jose-jwt is used. 
- OpenTelemetry instrumentation via code has been removed in favor of OTEL automatic instrumentation. See compose file and Dockerfile_OTel

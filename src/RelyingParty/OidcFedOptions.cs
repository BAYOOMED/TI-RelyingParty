// ReSharper disable InconsistentNaming

#pragma warning disable CS8618 // Non-nullable field must contain a non-null value when exiting constructor. Consider declaring as nullable.
using Microsoft.IdentityModel.Tokens;

namespace Com.Bayoomed.TelematikFederation;

/// <summary>
///     Configuration values for the Federation Relying Party
/// </summary>
public class OidcFedOptions
{
    /// <summary>
    ///     The issuer of the oidc federation relaying party
    /// </summary>
    public string Issuer { get; set; }

    /// <summary>
    ///     ClientName (openid_relying_party.client_name, A_23034-02)
    ///     https://gemspec.gematik.de/docs/gemSpec/gemSpec_IDP_FD/gemSpec_IDP_FD_V2.2.0/#A_23034-02
    /// </summary>
    public string ClientName { get; set; }

    /// <summary>
    ///     OrganizationName (openid_relying_party.organization_name, A_23034-02)
    /// </summary>
    public string OrganizationName { get; set; }

    /// <summary>
    ///     Keywords (openid_relying_party.keywords, A_23034-02): must contain
    ///     "product_type:&lt;Produkttyp&gt;" and "product_type_version:&lt;Version&gt;"
    /// </summary>
    public string[]? Keywords { get; set; }

    /// <summary>
    ///     Contacts (openid_relying_party.contacts, A_23034-02): must contain the support e-mail address
    /// </summary>
    public string[]? Contacts { get; set; }

    /// <summary>
    ///     ISS of federation master (default ist test environment - TU)
    /// </summary>
    public string FederationMaster { get; set; }

    /// <summary>
    ///     List of scope values (must match the scopes defined in gematik registration form)
    /// </summary>
    public string Scope { get; set; }

    /// <summary>
    ///     Redirect URIs registered with the Federation Master (defaults to {Issuer}/cb)
    /// </summary>
    public string[]? RedirectUris { get; set; }

    /// <summary>
    ///     Default ACR values (defaults to ["gematik-ehealth-loa-high"], the only value allowed by A_23034-02)
    /// </summary>
    public string[]? DefaultAcrValues { get; set; }

    /// <summary>
    ///     PEM encoded private key used to sign the entity statement
    /// </summary>
    public string SignPrivKey { get; set; }

    /// <summary>
    ///     A_28208: UUID v7 key identifier for the signing key. Auto-generated at startup.
    /// </summary>
    public string SignPrivKeyId { get; set; }

    /// <summary>
    ///     A_28859: PEM encoded next signing private key. Its public key is published in the Entity Statement and the
    ///     signed JWKS but not yet used for signing. Configure it at least 24 h before switching SignPrivKey.
    ///     https://gemspec.gematik.de/docs/gemSpec/gemSpec_IDP_FedMaster/gemSpec_IDP_FedMaster_V1.4.3/#A_28859
    /// </summary>
    public string? NextSignPrivKey { get; set; }

    /// <summary>
    ///     A_28208 / A_28859: UUID v7 key identifier for the next signing key. Auto-generated at startup.
    /// </summary>
    public string? NextSignPrivKeyId { get; set; }

    /// <summary>
    ///     PEM encoded private key used to decrypt the token response from sec idp
    /// </summary>
    public string EncPrivKey { get; set; }

    /// <summary>
    ///     A_28208: UUID v7 key identifier for the encryption key. Auto-generated at startup.
    /// </summary>
    public string EncPrivKeyId { get; set; }

    /// <summary>
    ///     A_28209: Previous encryption private keys (PEM encoded) that must remain usable for
    ///     decryption until the exp of the last Entity Statement in which they were published.
    /// </summary>
    public IList<string>? PreviousEncPrivKeys { get; set; }

    /// <summary>
    ///     The Federation Master JWKS exchanged OOB (default is JWKS of fed master in test environment - TU)
    /// </summary>
    public JsonWebKeySet FedMasterJwks { get; set; }
}
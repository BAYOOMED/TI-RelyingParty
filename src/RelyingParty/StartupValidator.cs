using Microsoft.Extensions.Caching.Distributed;
using Microsoft.IdentityModel.Tokens;
using Serilog;
using System.Net.Mail;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Com.Bayoomed.TelematikFederation;

/// <summary>
///     Startup validation and key bootstrapping.
///     Called once from Program.cs before the application starts accepting requests.
/// </summary>
internal static class StartupValidator
{
    /// <summary>
    ///     A_27585: Validates that all redirect URIs are well-formed absolute HTTPS URIs
    ///     without query, fragment, or user-info components.
    /// </summary>
    internal static void ValidateRedirectUris(string[] redirectUris, bool isDevelopment)
    {
        foreach (var uri in redirectUris)
        {
            if (!Uri.TryCreate(uri, UriKind.Absolute, out var parsed))
                throw new InvalidOperationException($"A_27585: redirect_uri '{uri}' is not a valid absolute URI.");
            if (!isDevelopment && parsed.Scheme != "https")
                throw new InvalidOperationException($"A_27585: redirect_uri '{uri}' must use HTTPS.");
            if (!string.IsNullOrEmpty(parsed.Query))
                throw new InvalidOperationException($"A_27585: redirect_uri '{uri}' must not contain a query part.");
            if (!string.IsNullOrEmpty(parsed.Fragment))
                throw new InvalidOperationException($"A_27585: redirect_uri '{uri}' must not contain a fragment.");
            if (!string.IsNullOrEmpty(parsed.UserInfo))
                throw new InvalidOperationException($"A_27585: redirect_uri '{uri}' must not contain user credentials.");
        }
    }

    /// <summary>
    ///     A_23034-02, Tabelle 4: value range of client_name and organization_name.
    ///     https://gemspec.gematik.de/docs/gemSpec/gemSpec_IDP_FD/gemSpec_IDP_FD_V2.2.0/#A_23034-02
    /// </summary>
    internal static readonly Regex EntityStatementNameRegex = new(@"^[à-üÀ-Üß\w\ \-\.\+\*\/]{1,128}$");

    /// <summary>
    ///     A_23034-02, Tabelle 4: only allowed value of default_acr_values.
    /// </summary>
    internal const string RequiredDefaultAcrValue = "gematik-ehealth-loa-high";

    private const string KeywordProductType = "product_type:";
    private const string KeywordProductTypeVersion = "product_type_version:";

    /// <summary>
    ///     Validates OrganizationName (A_23034-02, Tabelle 4: organization_name).
    /// </summary>
    internal static void ValidateOrganizationName(string? organizationName)
    {
        if (string.IsNullOrWhiteSpace(organizationName))
            throw new InvalidOperationException("OidcFederation:OrganizationName must be configured.");
        if (!EntityStatementNameRegex.IsMatch(organizationName))
            throw new InvalidOperationException(
                $"A_23034-02: OidcFederation:OrganizationName '{organizationName}' does not match the allowed " +
                $"value range {EntityStatementNameRegex} (note: '&' is not allowed since gemSpec_IDP_FD V2.2.0).");
    }

    /// <summary>
    ///     Validates ClientName (A_23034-02, Tabelle 4: client_name).
    /// </summary>
    internal static void ValidateClientName(string? clientName)
    {
        if (string.IsNullOrWhiteSpace(clientName))
            throw new InvalidOperationException("OidcFederation:ClientName must be configured.");
        if (!EntityStatementNameRegex.IsMatch(clientName))
            throw new InvalidOperationException(
                $"A_23034-02: OidcFederation:ClientName '{clientName}' does not match the allowed " +
                $"value range {EntityStatementNameRegex} (note: '&' is not allowed since gemSpec_IDP_FD V2.2.0).");
    }

    /// <summary>
    ///     Validates Keywords (A_23034-02, Tabelle 4: keywords with product_type and product_type_version).
    /// </summary>
    internal static void ValidateKeywords(string[]? keywords)
    {
        RequireKeyword(keywords, KeywordProductType);
        RequireKeyword(keywords, KeywordProductTypeVersion);
    }

    private static void RequireKeyword(string[]? keywords, string prefix)
    {
        var present = keywords?.Any(k =>
            k.StartsWith(prefix, StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(k[prefix.Length..])) ?? false;
        if (!present)
            throw new InvalidOperationException(
                $"A_23034-02: OidcFederation:Keywords must contain an entry '{prefix}<value>' " +
                "(gemSpec_IDP_FD V2.2.0, Tabelle 4, openid_relying_party.keywords).");
    }

    /// <summary>
    ///     Validates Contacts (A_23034-02, Tabelle 4: contacts with the support e-mail address).
    /// </summary>
    internal static void ValidateContacts(string[]? contacts)
    {
        var hasEmail = contacts?.Any(c => MailAddress.TryCreate(c, out var mail) && mail.Address == c) ?? false;
        if (!hasEmail)
            throw new InvalidOperationException(
                "A_23034-02: OidcFederation:Contacts must contain the e-mail address for support requests " +
                "(gemSpec_IDP_FD V2.2.0, Tabelle 4, openid_relying_party.contacts).");
    }

    /// <summary>
    ///     Validates DefaultAcrValues if set (A_23034-02, Tabelle 4: default_acr_values).
    /// </summary>
    internal static void ValidateDefaultAcrValues(string[]? defaultAcrValues)
    {
        if (defaultAcrValues is null || defaultAcrValues.Length == 0)
            return;
        if (defaultAcrValues.Length != 1 || defaultAcrValues[0] != RequiredDefaultAcrValue)
            throw new InvalidOperationException(
                $"A_23034-02: OidcFederation:DefaultAcrValues must be [\"{RequiredDefaultAcrValue}\"] or unset, " +
                $"but was [{string.Join(", ", defaultAcrValues.Select(v => $"\"{v}\""))}].");
    }

    /// <summary>
    ///     A_28208: Resolves or generates UUID v7 key identifiers for all configured private keys.
    ///     Key IDs are persisted in the distributed cache, keyed by JWK thumbprint.
    /// </summary>
    internal static void ResolveAllKeyIds(IDistributedCache cache, OidcFedOptions fedOpts, AuthServerOptions authOpts)
    {
        fedOpts.SignPrivKeyId = ResolveKeyId(cache, fedOpts.SignPrivKey);
        fedOpts.EncPrivKeyId = ResolveKeyId(cache, fedOpts.EncPrivKey);
        if (!string.IsNullOrEmpty(fedOpts.NextSignPrivKey))
            fedOpts.NextSignPrivKeyId = ResolveKeyId(cache, fedOpts.NextSignPrivKey);
        authOpts.SignPrivKeyId = ResolveKeyId(cache, authOpts.SignPrivKey);
    }

    /// <summary>
    ///     A_23185-01: Validates that no key exceeds the maximum age of 398 days.
    /// </summary>
    internal static void ValidateAllKeyAges(OidcFedOptions fedOpts, AuthServerOptions authOpts)
    {
        const int maxKeyAgeDays = 398;
        ValidateKeyAge(fedOpts.SignPrivKeyId, "OidcFederation:SignPrivKey", maxKeyAgeDays);
        ValidateKeyAge(fedOpts.EncPrivKeyId, "OidcFederation:EncPrivKey", maxKeyAgeDays);
        ValidateKeyAge(authOpts.SignPrivKeyId, "AuthServer:SignPrivKey", maxKeyAgeDays);
    }

    private static string ResolveKeyId(IDistributedCache cache, string pemKey)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(pemKey);
        var secKey = new ECDsaSecurityKey(ecdsa);
        var thumbprint = Base64UrlEncoder.Encode(secKey.ComputeJwkThumbprint());
        var cacheKey = $"kid:{thumbprint}";
        var existing = cache.GetString(cacheKey);
        if (existing != null)
            return existing;
        var kid = Guid.CreateVersion7().ToString();
        cache.SetString(cacheKey, kid);
        return kid;
    }

    private static void ValidateKeyAge(string keyId, string keyName, int maxDays)
    {
        if (!Guid.TryParse(keyId, out var guid) || guid.Version != 7) return;
        var createdAt = GetUuid7Timestamp(guid);
        var age = DateTimeOffset.UtcNow - createdAt;
        if (age.TotalDays > maxDays)
            throw new InvalidOperationException(
                $"A_23185-01: {keyName} is {age.TotalDays:F0} days old (created {createdAt:yyyy-MM-dd}). " +
                $"Keys must be rotated after {maxDays} days.");
        if (age.TotalDays > maxDays - 30)
            Log.Warning("A_23185-01: {KeyName} is {AgeDays:F0} days old and approaching the {MaxDays}-day limit. " +
                         "Plan key rotation soon.", keyName, age.TotalDays, maxDays);
    }

    private static DateTimeOffset GetUuid7Timestamp(Guid uuid)
    {
        Span<byte> bytes = stackalloc byte[16];
        uuid.TryWriteBytes(bytes, bigEndian: true, out _);
        long unixMs = ((long)bytes[0] << 40) | ((long)bytes[1] << 32) | ((long)bytes[2] << 24) |
                      ((long)bytes[3] << 16) | ((long)bytes[4] << 8) | bytes[5];
        return DateTimeOffset.FromUnixTimeMilliseconds(unixMs);
    }
}

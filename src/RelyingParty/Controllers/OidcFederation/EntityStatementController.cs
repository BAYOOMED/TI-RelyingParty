using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Com.Bayoomed.TelematikFederation.OidcResponse;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using JsonClaimValueTypes = Microsoft.IdentityModel.JsonWebTokens.JsonClaimValueTypes;
using JwtRegisteredClaimNames = Microsoft.IdentityModel.JsonWebTokens.JwtRegisteredClaimNames;

namespace Com.Bayoomed.TelematikFederation.Controllers.OidcFederation;

public class EntityStatementController(IOptions<OidcFedOptions> options) : ControllerBase
{
    private readonly string _clientName = options.Value.ClientName;
    private readonly string[]? _defaultAcrValues = options.Value.DefaultAcrValues;
    private readonly string _fedMaster = options.Value.FederationMaster;
    private readonly string _issuer = options.Value.Issuer;
    private readonly string _organizationName = options.Value.OrganizationName;
    private readonly string[]? _keywords = options.Value.Keywords;
    private readonly string[]? _contacts = options.Value.Contacts;
    private readonly string[]? _redirectUris = options.Value.RedirectUris;
    private readonly string _scope = options.Value.Scope;
    private readonly string _signPrivKey = options.Value.SignPrivKey;
    private readonly string _signPrivKeyId = options.Value.SignPrivKeyId;
    private readonly string? _nextSignPrivKey = options.Value.NextSignPrivKey;
    private readonly string? _nextSignPrivKeyId = options.Value.NextSignPrivKeyId;

    /// <summary>
    ///     Returns the signed Entity Statement of the Relying Party (OIDC Federation)
    /// </summary>
    /// <returns></returns>
    [HttpGet]
    public ContentResult Get()
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(_signPrivKey);
        var secKey = new ECDsaSecurityKey(ecdsa);
        // A_28208: Use configured UUID v7 key identifier
        // A_23034-02, Tabelle 2: kid in UUID7 format
        // https://gemspec.gematik.de/docs/gemSpec/gemSpec_IDP_FD/gemSpec_IDP_FD_V2.2.0/#A_23034-02
        secKey.KeyId = _signPrivKeyId;

        var signingCredentials = new SigningCredentials(secKey, SecurityAlgorithms.EcdsaSha256)
        {
            CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false }
        };
        var header = new JwtHeader(signingCredentials, null,
            "entity-statement+jwt");
        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Iat, EpochTime.GetIntDate(DateTime.UtcNow).ToString(),
                ClaimValueTypes.Integer64),
            new Claim(JwtRegisteredClaimNames.Sub, _issuer,
                ClaimValueTypes.String),
            new Claim("jwks", JsonSerializer.Serialize(CreateJwks(ecdsa)).RemoveEmptyArrayProperties(), JsonClaimValueTypes.Json),
            new Claim("authority_hints", JsonSerializer.Serialize(new[] { _fedMaster }),
                JsonClaimValueTypes.JsonArray),
            new Claim("metadata", JsonSerializer.Serialize(
                new EntityStatementJwtMetadata(_issuer, _clientName, _scope, _organizationName, _redirectUris,
                    _defaultAcrValues, _keywords, _contacts)
            ).RemoveEmptyArrayProperties(), JsonClaimValueTypes.Json)
        };
        var payload = new JwtPayload(_issuer, null, claims, null,
            DateTime.UtcNow.AddMinutes(120));

        var token = new JwtSecurityToken(header, payload);
        return new ContentResult
        {
            Content = new JwtSecurityTokenHandler().WriteToken(token),
            StatusCode = (int)HttpStatusCode.OK,
            ContentType = "application/entity-statement+jwt"
        };
    }


    private JsonWebKeySet CreateJwks(ECDsa key)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(key.ExportSubjectPublicKeyInfoPem());
        var secKey = new ECDsaSecurityKey(ecdsa);
        // A_28208: Use configured UUID v7 key identifier
        secKey.KeyId = _signPrivKeyId;
        var jwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(secKey);
        jwk.Use = "sig";
        jwk.Alg = SecurityAlgorithms.EcdsaSha256;
        // A_23034-02, Tabelle 3: jwks only contains Entity Statement signing keys
        var jwks = new JsonWebKeySet();
        jwks.Keys.Add(jwk);

        // A_28859 (gemSpec_IDP_FedMaster): publish the next signing key at least 24 h before it is used
        // https://gemspec.gematik.de/docs/gemSpec/gemSpec_IDP_FedMaster/gemSpec_IDP_FedMaster_V1.4.3/#A_28859
        if (!string.IsNullOrEmpty(_nextSignPrivKey) && !string.IsNullOrEmpty(_nextSignPrivKeyId))
        {
            using var nextEcdsa = ECDsa.Create();
            nextEcdsa.ImportFromPem(_nextSignPrivKey);
            using var nextPub = ECDsa.Create();
            nextPub.ImportFromPem(nextEcdsa.ExportSubjectPublicKeyInfoPem());
            var nextSecKey = new ECDsaSecurityKey(nextPub);
            nextSecKey.KeyId = _nextSignPrivKeyId;
            var nextJwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(nextSecKey);
            nextJwk.Use = "sig";
            nextJwk.Alg = SecurityAlgorithms.EcdsaSha256;
            jwks.Keys.Add(nextJwk);
        }

        return jwks;
    }
}
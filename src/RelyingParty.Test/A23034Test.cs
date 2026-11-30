using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text.Json;
using Com.Bayoomed.TelematikFederation;
using Com.Bayoomed.TelematikFederation.Controllers.OidcFederation;
using Com.Bayoomed.TelematikFederation.Services;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Moq;

namespace RelyingParty.Test;

/// <summary>
///     A_23034-02: Entity Statement of the Relying Party.
///     https://gemspec.gematik.de/docs/gemSpec/gemSpec_IDP_FD/gemSpec_IDP_FD_V2.2.0/#A_23034-02
/// </summary>
[TestClass]
public class A23034Test
{
    /// <summary>
    ///     A_28857 (gemSpec_IDP_FedMaster): exp - iat of the Entity Statement must not exceed 24 h.
    /// </summary>
    [TestMethod]
    public void A23034_TestEntityStatementExpiration()
    {
        var opt = new Mock<IOptions<OidcFedOptions>>();
        opt.Setup(o => o.Value).Returns(new OidcFedOptions
        {
            FedMasterJwks = new JsonWebKeySet(),
            FederationMaster = "https://federationmaster",
            Issuer = "issuer",
            ClientName = "clientname",
            OrganizationName = "Test Organization",
            SignPrivKey = ECDsa.Create().ExportECPrivateKeyPem()
        });
        var cnt = new EntityStatementController(opt.Object);
        var res = cnt.Get();
        var token = new JwtSecurityTokenHandler().ReadToken(res.Content) as JwtSecurityToken;
        
        Assert.IsTrue(token.ValidTo <= DateTime.UtcNow.AddHours(24));
        Assert.IsTrue(token.ValidTo - token.IssuedAt <= TimeSpan.FromHours(24), "A_28857: exp - iat must not exceed 24 h");
    }

    /// <summary>
    ///     A_23034-02: organization_name ist im Metadatenblock openid_relying_party anzugeben.
    /// </summary>
    [TestMethod]
    public void A23034_OrganizationNameInOpenIdRelyingParty()
    {
        var opt = new Mock<IOptions<OidcFedOptions>>();
        opt.Setup(o => o.Value).Returns(new OidcFedOptions
        {
            FedMasterJwks = new JsonWebKeySet(),
            FederationMaster = "https://federationmaster",
            Issuer = "issuer",
            ClientName = "clientname",
            OrganizationName = "Test Organization",
            SignPrivKey = ECDsa.Create().ExportECPrivateKeyPem()
        });
        var cnt = new EntityStatementController(opt.Object);
        var res = cnt.Get();
        var token = new JwtSecurityTokenHandler().ReadToken(res.Content) as JwtSecurityToken;
        using var metadata = JsonDocument.Parse(JsonSerializer.Serialize(token!.Payload["metadata"]));

        Assert.AreEqual("Test Organization",
            metadata.RootElement.GetProperty("openid_relying_party").GetProperty("organization_name").GetString());
    }

    /// <summary>
    ///     A_23034-02, Tabelle 3: metadata contains openid_relying_party.
    /// </summary>
    [TestMethod]
    public void A23034_02_MetadataContainsOpenIdRelyingParty()
    {
        using var metadata = GetMetadata(CreateOptions());
        var blocks = metadata.RootElement.EnumerateObject().Select(p => p.Name).ToList();
        CollectionAssert.Contains(blocks, "openid_relying_party");
    }

    /// <summary>
    ///     A_23034-02, Tabelle 4: keywords and contacts are published in openid_relying_party.
    /// </summary>
    [TestMethod]
    public void A23034_02_KeywordsAndContactsInOpenIdRelyingParty()
    {
        using var metadata = GetMetadata(CreateOptions());
        var rp = metadata.RootElement.GetProperty("openid_relying_party");

        CollectionAssert.AreEqual(new[] { "product_type:RP", "product_type_version:1.0.0" },
            rp.GetProperty("keywords").EnumerateArray().Select(e => e.GetString()).ToArray());
        CollectionAssert.AreEqual(new[] { "support@example.com" },
            rp.GetProperty("contacts").EnumerateArray().Select(e => e.GetString()).ToArray());
    }

    /// <summary>
    ///     A_23034-02, Tabelle 4: default_acr_values is ["gematik-ehealth-loa-high"].
    /// </summary>
    [TestMethod]
    public void A23034_02_DefaultAcrValuesIsLoaHighArray()
    {
        using var metadata = GetMetadata(CreateOptions());
        var acr = metadata.RootElement.GetProperty("openid_relying_party").GetProperty("default_acr_values");
        Assert.AreEqual(JsonValueKind.Array, acr.ValueKind);
        CollectionAssert.AreEqual(new[] { "gematik-ehealth-loa-high" },
            acr.EnumerateArray().Select(e => e.GetString()).ToArray());
    }

    /// <summary>
    ///     A_23034-02, Tabelle 2: header alg ES256, kid in UUID7 format, typ entity-statement+jwt.
    /// </summary>
    [TestMethod]
    public void A23034_02_HeaderAlgKidTyp()
    {
        var res = new EntityStatementController(Options.Create(CreateOptions())).Get();
        var token = new JwtSecurityTokenHandler().ReadJwtToken(res.Content);

        Assert.AreEqual("ES256", token.Header.Alg);
        Assert.AreEqual("entity-statement+jwt", token.Header.Typ);
        Assert.IsTrue(Guid.TryParse(token.Header.Kid, out var kid) && kid.Version == 7, "kid must be UUID7");
    }

    /// <summary>
    ///     A_23034-02, Tabelle 4: empty DefaultAcrValues falls back to gematik-ehealth-loa-high.
    /// </summary>
    [TestMethod]
    public void A23034_02_EmptyDefaultAcrValuesFallsBackToLoaHigh()
    {
        var opts = CreateOptions();
        opts.DefaultAcrValues = [];
        using var metadata = GetMetadata(opts);
        var acr = metadata.RootElement.GetProperty("openid_relying_party").GetProperty("default_acr_values");
        CollectionAssert.AreEqual(new[] { "gematik-ehealth-loa-high" },
            acr.EnumerateArray().Select(e => e.GetString()).ToArray());
    }

    private static OidcFedOptions CreateOptions() => new()
    {
        FedMasterJwks = new JsonWebKeySet(),
        FederationMaster = "https://federationmaster",
        Issuer = "https://issuer",
        ClientName = "clientname",
        OrganizationName = "Test Organization",
        Keywords = ["product_type:RP", "product_type_version:1.0.0"],
        Contacts = ["support@example.com"],
        Scope = "openid",
        SignPrivKey = ECDsa.Create(ECCurve.NamedCurves.nistP256).ExportECPrivateKeyPem(),
        SignPrivKeyId = Guid.CreateVersion7().ToString()
    };

    private static JsonDocument GetMetadata(OidcFedOptions opts)
    {
        var res = new EntityStatementController(Options.Create(opts)).Get();
        var token = new JwtSecurityTokenHandler().ReadJwtToken(res.Content);
        return JsonDocument.Parse(JsonSerializer.Serialize(token.Payload["metadata"]));
    }
}

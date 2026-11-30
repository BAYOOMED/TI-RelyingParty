using System.IdentityModel.Tokens.Jwt;
using Com.Bayoomed.TelematikFederation.Services;
using Microsoft.Extensions.Caching.Distributed;
using Moq;

namespace RelyingParty.Test;

/// <summary>
///     A_28848 (gemSpec_IDP_FedMaster): Entity Statements of other participants are fetched again after 12 h
///     at the latest (replaces gemSpec_IDP_FD A_23039, removed in 2.2.0).
///     https://gemspec.gematik.de/docs/gemSpec/gemSpec_IDP_FedMaster/gemSpec_IDP_FedMaster_V1.4.3/#A_28848
/// </summary>
[TestClass]
public class A28848_CacheTest
{
    [TestMethod]
    public async Task A28848_FedEsCacheUseExpirationIfLessThan12h()
    {
        var dCache = new Mock<IDistributedCache>();
        var cache = new CacheService(dCache.Object);
        var exp = DateTime.UtcNow.AddHours(11);
        var es = new JwtPayload("iss", "sub", null, null, exp);
        await cache.AddFedMasterEntityStatement(es);
        dCache.Verify(d => d.SetAsync(It.IsAny<string>(), It.IsAny<byte[]>(),
            It.Is<DistributedCacheEntryOptions>(o =>
                o.AbsoluteExpiration <= exp.AddMinutes(1) && o.AbsoluteExpiration >= exp.AddMinutes(-1)),
            It.IsAny<CancellationToken>()));
    }

    [TestMethod]
    public async Task A28848_FedEsCacheUse12hIfExpirationMoreThan12h()
    {
        var dCache = new Mock<IDistributedCache>();
        var cache = new CacheService(dCache.Object);
        var exp = DateTime.UtcNow.AddHours(13);
        var es = new JwtPayload("iss", "sub", null, null, exp);
        await cache.AddFedMasterEntityStatement(es);
        dCache.Verify(d => d.SetAsync(It.IsAny<string>(), It.IsAny<byte[]>(),
            It.Is<DistributedCacheEntryOptions>(o =>
                o.AbsoluteExpiration <= DateTime.UtcNow.AddHours(12).AddMinutes(1) &&
                o.AbsoluteExpiration >= DateTime.UtcNow.AddHours(12).AddMinutes(-1)),
            It.IsAny<CancellationToken>()));
    }
    
    [TestMethod]
    public async Task A28848_SecEsCacheUseExpirationIfLessThan12h()
    {
        var dCache = new Mock<IDistributedCache>();
        var cache = new CacheService(dCache.Object);
        var exp = DateTime.UtcNow.AddHours(11);
        var es = new JwtPayload("iss", "sub", null, null, exp);
        await cache.AddSectorIdPEntityStatement("iss", es);
        dCache.Verify(d => d.SetAsync(It.IsAny<string>(), It.IsAny<byte[]>(),
            It.Is<DistributedCacheEntryOptions>(o =>
                o.AbsoluteExpiration <= exp.AddMinutes(1) && o.AbsoluteExpiration >= exp.AddMinutes(-1)),
            It.IsAny<CancellationToken>()));
    }

    [TestMethod]
    public async Task A28848_SecEsCacheUse12hIfExpirationMoreThan12h()
    {
        var dCache = new Mock<IDistributedCache>();
        var cache = new CacheService(dCache.Object);
        var exp = DateTime.UtcNow.AddHours(13);
        var es = new JwtPayload("iss", "sub", null, null, exp);
        await cache.AddSectorIdPEntityStatement("iss", es);
        dCache.Verify(d => d.SetAsync(It.IsAny<string>(), It.IsAny<byte[]>(),
            It.Is<DistributedCacheEntryOptions>(o =>
                o.AbsoluteExpiration <= DateTime.UtcNow.AddHours(12).AddMinutes(1) &&
                o.AbsoluteExpiration >= DateTime.UtcNow.AddHours(12).AddMinutes(-1)),
            It.IsAny<CancellationToken>()));
    }
    
    [TestMethod]
    public async Task A28848_FedSecEsCacheUseExpirationIfLessThan12h()
    {
        var dCache = new Mock<IDistributedCache>();
        var cache = new CacheService(dCache.Object);
        var exp = DateTime.UtcNow.AddHours(11);
        var es = new JwtPayload("iss", "sub", null, null, exp);
        await cache.AddFedMasterEntityStatementForSectorIdP("iss", es);
        dCache.Verify(d => d.SetAsync(It.IsAny<string>(), It.IsAny<byte[]>(),
            It.Is<DistributedCacheEntryOptions>(o =>
                o.AbsoluteExpiration <= exp.AddMinutes(1) && o.AbsoluteExpiration >= exp.AddMinutes(-1)),
            It.IsAny<CancellationToken>()));
    }

    [TestMethod]
    public async Task A28848_FedSecEsCacheUse12hIfExpirationMoreThan12h()
    {
        var dCache = new Mock<IDistributedCache>();
        var cache = new CacheService(dCache.Object);
        var exp = DateTime.UtcNow.AddHours(13);
        var es = new JwtPayload("iss", "sub", null, null, exp);
        await cache.AddFedMasterEntityStatementForSectorIdP("iss", es);
        dCache.Verify(d => d.SetAsync(It.IsAny<string>(), It.IsAny<byte[]>(),
            It.Is<DistributedCacheEntryOptions>(o =>
                o.AbsoluteExpiration <= DateTime.UtcNow.AddHours(12).AddMinutes(1) &&
                o.AbsoluteExpiration >= DateTime.UtcNow.AddHours(12).AddMinutes(-1)),
            It.IsAny<CancellationToken>()));
    }
}
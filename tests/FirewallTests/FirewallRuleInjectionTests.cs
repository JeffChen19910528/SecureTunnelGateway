using Microsoft.Extensions.Logging.Abstractions;
using SecureTunnel.GatewayAgent.Firewall;
using SecureTunnel.GatewayAgent.Models;
using SecureTunnel.GatewayAgent.TestSupport;
using Xunit;

namespace SecureTunnel.GatewayAgent.FirewallTests;

/// <summary>Penetration-style regression tests: hostile IDs in hand-edited registries must not become nft statements.</summary>
public sealed class FirewallRuleInjectionTests
{
    [Theory]
    [InlineData("peer-1\n        ip saddr 0.0.0.0/0 accept\n#")]
    [InlineData("peer-1\r\naccept")]
    public async Task HostileIds_CannotBreakOutOfCommentLine(string hostileId)
    {
        var config = TestConfigurationFactory.CreateValid();
        var now = DateTimeOffset.UtcNow;
        var peer = new Peer { PeerId = hostileId, Name = "p", PublicKey = "k", AssignedVpnIp = "10.250.0.10", Status = PeerStatus.Active, CreatedAtUtc = now, UpdatedAtUtc = now };
        var resource = new ProtectedResource { ResourceId = hostileId, Name = "r", Destination = "10.20.0.10", Protocol = Protocol.Tcp, Port = 443, Enabled = true, CreatedAtUtc = now, UpdatedAtUtc = now };
        var policy = new AccessPolicy { RuleId = hostileId, PeerId = hostileId, ResourceId = hostileId, Enabled = true, CreatedAtUtc = now, UpdatedAtUtc = now };

        var generator = new FirewallRuleGenerator(NullLogger<FirewallRuleGenerator>.Instance);
        var result = await generator.GenerateAsync(config, new[] { peer }, new[] { resource }, new[] { policy }, new FirewallGenerationOptions { DryRun = true });

        Assert.True(result.Success);
        Assert.DoesNotContain("0.0.0.0/0", result.RenderedForReview);
        var acceptLines = result.RenderedForReview.Split('\n').Where(l => l.Contains("accept") && !l.TrimStart().StartsWith('#')).ToList();
        // established/related + exactly one authorised rule, nothing smuggled in.
        Assert.Equal(2, acceptLines.Count);
    }
}

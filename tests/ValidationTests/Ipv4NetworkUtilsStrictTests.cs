using SecureTunnel.GatewayAgent.Validation;
using Xunit;

namespace SecureTunnel.GatewayAgent.ValidationTests;

public sealed class Ipv4NetworkUtilsStrictTests
{
    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("0.0.0.0")]
    [InlineData("255.255.255.255")]
    public void TryParseIp_CanonicalDottedQuad_Accepted(string value) =>
        Assert.True(Ipv4NetworkUtils.TryParseIp(value, out _));

    [Theory]
    [InlineData("010.0.0.1")]      // octal-looking: IPAddress.TryParse reads it as 8.0.0.1
    [InlineData("0x0A.1.1.1")]     // hex
    [InlineData("10.1")]           // legacy short form
    [InlineData("10.0.0.256")]
    [InlineData("10.0.0.1 ")]
    [InlineData(" 10.0.0.1")]
    [InlineData("10.0.0.1\n")]
    [InlineData("10.0.0.1\naccept")]
    [InlineData("10.0.0.")]
    [InlineData("10..0.1")]
    [InlineData("10.0.0.1.1")]
    [InlineData("::1")]
    [InlineData("")]
    public void TryParseIp_NonCanonical_Rejected(string value) =>
        Assert.False(Ipv4NetworkUtils.TryParseIp(value, out _));

    [Theory]
    [InlineData("10.0.0.0/24", true)]
    [InlineData("10.0.0.0/32", true)]
    [InlineData("10.0.0.0/33", false)]
    [InlineData("10.0.0.0/-1", false)]
    [InlineData("10.0.0.0/+8", false)]
    [InlineData("10.0.0.0/", false)]
    [InlineData("010.0.0.0/24", false)]
    [InlineData("10.0.0.0/24/1", false)]
    public void TryParseCidr_Strict(string value, bool expected) =>
        Assert.Equal(expected, Ipv4NetworkUtils.TryParseCidr(value, out _, out _));
}

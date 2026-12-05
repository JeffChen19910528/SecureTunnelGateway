namespace SecureTunnel.GatewayAgent.Validation;

/// <summary>
/// Minimal IPv4 CIDR helpers used by configuration validation. Deliberately IPv4-only:
/// IPv6 is not part of the validated data plane yet (see docs/security-model.md 第十五節).
/// </summary>
public static class Ipv4NetworkUtils
{
    /// <summary>
    /// Accepts only canonical dotted-quad notation. IPAddress.TryParse also accepts "10.1", "0x0a.0.0.1" and
    /// octal "010.0.0.1", which gave one address several spellings: string comparisons then missed duplicates, and
    /// nft/wg could read a different address than the one that was validated.
    /// </summary>
    public static bool TryParseIp(string value, out uint address)
    {
        address = 0;
        var parts = value?.Split('.');
        if (parts is not { Length: 4 })
        {
            return false;
        }

        uint result = 0;
        foreach (var part in parts)
        {
            if (!TryParseCanonicalNumber(part, 255, out var octet))
            {
                return false;
            }

            result = (result << 8) | (uint)octet;
        }

        address = result;
        return true;
    }

    public static bool TryParseCidr(string cidr, out uint networkAddress, out int prefixLength)
    {
        networkAddress = 0;
        prefixLength = 0;

        var parts = cidr?.Split('/');
        if (parts is not { Length: 2 } || !TryParseIp(parts[0], out var address) || !TryParseCanonicalNumber(parts[1], 32, out prefixLength))
        {
            return false;
        }

        networkAddress = address;
        return true;
    }

    private static bool TryParseCanonicalNumber(string text, int max, out int value)
    {
        value = 0;
        if (text.Length is 0 or > 3 || (text.Length > 1 && text[0] == '0'))
        {
            return false;
        }

        foreach (var c in text)
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }

            value = value * 10 + (c - '0');
        }

        return value <= max;
    }

    public static bool IsAddressInCidr(uint address, uint networkAddress, int prefixLength)
    {
        if (prefixLength == 0)
        {
            return true;
        }

        var mask = prefixLength == 32 ? 0xFFFFFFFFu : ~(0xFFFFFFFFu >> prefixLength);
        return (address & mask) == (networkAddress & mask);
    }

    public static bool CidrsOverlap(uint networkA, int prefixA, uint networkB, int prefixB)
    {
        var minPrefix = Math.Min(prefixA, prefixB);
        var mask = minPrefix == 0 ? 0u : (minPrefix == 32 ? 0xFFFFFFFFu : ~(0xFFFFFFFFu >> minPrefix));
        return (networkA & mask) == (networkB & mask);
    }
}

namespace SecureTunnel.GatewayAgent.Validation;

/// <summary>
/// Minimal IPv4 CIDR helpers used by configuration validation. Deliberately IPv4-only:
/// IPv6 is not part of the validated data plane yet (see docs/security-model.md 第十五節).
/// </summary>
public static class Ipv4NetworkUtils
{
    public static bool TryParseIp(string value, out uint address)
    {
        address = 0;
        return TryParseStrictDottedQuad(value, out address);
    }

    /// <summary>
    /// Strict a.b.c.d parser: exactly four decimal octets (0-255), no leading zeros, no whitespace.
    /// <see cref="IPAddress.TryParse(string?, out IPAddress?)"/> also accepts legacy forms such as
    /// "010.0.0.1" (octal -> 8.0.0.1), "0x0A.1.1.1" and "10.1"; a validator and nftables could then
    /// disagree about which address was authorised, so those forms are rejected outright.
    /// </summary>
    public static bool TryParseStrictDottedQuad(string? value, out uint address)
    {
        address = 0;
        if (value is null || value.Length < 7 || value.Length > 15)
        {
            return false;
        }

        uint result = 0;
        var octets = 0;
        var i = 0;
        while (i <= value.Length)
        {
            var start = i;
            var octet = 0;
            while (i < value.Length && value[i] is >= '0' and <= '9')
            {
                octet = (octet * 10) + (value[i] - '0');
                if (octet > 255) return false;
                i++;
            }

            var digits = i - start;
            if (digits == 0 || digits > 3 || (digits > 1 && value[start] == '0')) return false;

            result = (result << 8) | (uint)octet;
            octets++;

            if (i == value.Length) break;
            if (value[i] != '.') return false;
            i++;
        }

        if (octets != 4) return false;
        address = result;
        return true;
    }

    public static bool TryParseCidr(string cidr, out uint networkAddress, out int prefixLength)
    {
        networkAddress = 0;
        prefixLength = 0;

        var parts = cidr.Split('/');
        if (parts.Length != 2)
        {
            return false;
        }

        if (!TryParseStrictDottedQuad(parts[0], out networkAddress))
        {
            return false;
        }

        if (parts[1].Length is 0 or > 2 || !parts[1].All(char.IsAsciiDigit) ||
            !int.TryParse(parts[1], out prefixLength) || prefixLength > 32)
        {
            networkAddress = 0;
            prefixLength = 0;
            return false;
        }

        return true;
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

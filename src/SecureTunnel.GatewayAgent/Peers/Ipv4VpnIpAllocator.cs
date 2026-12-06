using SecureTunnel.GatewayAgent.Models;
using SecureTunnel.GatewayAgent.Validation;

namespace SecureTunnel.GatewayAgent.Peers;

/// <summary>
/// Statuses whose peers are considered to still "occupy" their VPN IP, so it cannot be
/// handed out to a different peer. Revoked and Removed peers release their IP (see
/// Models/PeerStatus.cs for the full policy rationale).
/// </summary>
public sealed class Ipv4VpnIpAllocator : IVpnIpAllocator
{
    private static readonly PeerStatus[] OccupyingStatuses = { PeerStatus.Pending, PeerStatus.Active, PeerStatus.Disabled };

    public VpnIpAllocationResult Allocate(GatewayConfiguration config, IReadOnlyCollection<Peer> existingPeers, string? requestedIp = null, string? excludePeerId = null)
    {
        if (!Ipv4NetworkUtils.TryParseIp(config.Network.ClientAddressPoolStart, out var poolStart) ||
            !Ipv4NetworkUtils.TryParseIp(config.Network.ClientAddressPoolEnd, out var poolEnd))
        {
            return Fail("network.clientAddressPoolStart/End is not a valid IP range; cannot allocate. Run `securetunnel-gateway validate` first.");
        }

        if (!string.IsNullOrWhiteSpace(requestedIp))
        {
            if (!Ipv4NetworkUtils.TryParseIp(requestedIp, out var requested))
            {
                return Fail($"'{requestedIp}' is not a valid IPv4 address.");
            }

            if (requested < poolStart || requested > poolEnd)
            {
                return Fail($"'{requestedIp}' is outside the configured client pool ({config.Network.ClientAddressPoolStart}-{config.Network.ClientAddressPoolEnd}).");
            }

            if (!IsAllowedCandidate(config, requested, out var reason))
            {
                return Fail($"'{requestedIp}' cannot be allocated: {reason}");
            }

            if (BuildOccupiedSet(existingPeers, excludePeerId).Contains(requestedIp))
            {
                return Fail($"'{requestedIp}' is already assigned to another peer.");
            }

            return new VpnIpAllocationResult { Success = true, AllocatedIp = requestedIp, Message = $"Reserved '{requestedIp}'." };
        }

        // O(peers + pool) instead of O(pool x peers): occupied addresses are hashed once up front.
        // `ulong` loop counter: with a pool ending at 255.255.255.255 a `uint` counter would wrap to 0
        // and never terminate.
        var occupied = BuildOccupiedSet(existingPeers, excludePeerId);
        for (ulong candidate = poolStart; candidate <= poolEnd; candidate++)
        {
            if (!IsAllowedCandidate(config, (uint)candidate, out _))
            {
                continue;
            }

            var candidateStr = ToIpString((uint)candidate);
            if (!occupied.Contains(candidateStr))
            {
                return new VpnIpAllocationResult { Success = true, AllocatedIp = candidateStr, Message = $"Allocated '{candidateStr}'." };
            }
        }

        return Fail($"No free IP available in the client pool ({config.Network.ClientAddressPoolStart}-{config.Network.ClientAddressPoolEnd}). Pool exhausted.");
    }

    public bool IsAvailable(GatewayConfiguration config, IReadOnlyCollection<Peer> existingPeers, string ip, string? excludePeerId = null)
    {
        if (!Ipv4NetworkUtils.TryParseIp(ip, out var address))
        {
            return false;
        }

        return IsAllowedCandidate(config, address, out _) && !BuildOccupiedSet(existingPeers, excludePeerId).Contains(ip);
    }

    private static bool IsAllowedCandidate(GatewayConfiguration config, uint candidate, out string reason)
    {
        if (Ipv4NetworkUtils.TryParseIp(config.Network.GatewayVpnAddress, out var gatewayIp) && candidate == gatewayIp)
        {
            reason = "conflicts with the Gateway's own VPN address.";
            return false;
        }

        if (Ipv4NetworkUtils.TryParseCidr(config.Network.VpnCidr, out var network, out var prefix))
        {
            var broadcast = prefix == 32 ? network : network | (uint.MaxValue >> prefix);
            if (candidate == network)
            {
                reason = "is the VPN network address.";
                return false;
            }

            if (candidate == broadcast)
            {
                reason = "is the VPN broadcast address.";
                return false;
            }
        }

        reason = string.Empty;
        return true;
    }

    private static HashSet<string> BuildOccupiedSet(IReadOnlyCollection<Peer> existingPeers, string? excludePeerId)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in existingPeers)
        {
            if (!string.Equals(p.PeerId, excludePeerId, StringComparison.Ordinal) &&
                Array.IndexOf(OccupyingStatuses, p.Status) >= 0)
            {
                set.Add(p.AssignedVpnIp);
            }
        }

        return set;
    }

    private static string ToIpString(uint value) =>
        $"{(value >> 24) & 0xFF}.{(value >> 16) & 0xFF}.{(value >> 8) & 0xFF}.{value & 0xFF}";

    private static VpnIpAllocationResult Fail(string message) => new() { Success = false, Message = message };
}

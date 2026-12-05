using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;
using SecureTunnel.GatewayAgent.Models;

namespace SecureTunnel.GatewayAgent.Lifecycle;

/// <summary>
/// Configuration History persisted as a small JSON index plus one immutable, content-addressed payload file per
/// distinct Peer/Resource/Policy set in "&lt;history&gt;.d/". Payloads are read only when a version's data is used, so
/// status checks and applies no longer parse and rewrite every retained snapshot. Histories written by earlier
/// releases (data embedded in the index) are still read and are converted on the next save. Same atomic-write / fail-closed
/// pattern as the Peer/Resource/Policy Registries (see Peers/JsonFilePeerRepository.cs).
/// Never contains any secret: ConfigurationSnapshot deliberately excludes private keys
/// (see Models/ConfigurationSnapshot.cs).
/// </summary>
public sealed class JsonFileConfigurationHistoryRepository : IConfigurationHistoryRepository
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly JsonSerializerOptions PayloadOptions = new(SerializerOptions) { WriteIndented = false };

    // Payload id of snapshots this instance already wrote, so the repeated saves of one apply do not re-serialize it.
    private readonly System.Runtime.CompilerServices.ConditionalWeakTable<ConfigurationSnapshot, string> _written = new();

    private readonly ILogger<JsonFileConfigurationHistoryRepository> _logger;

    public JsonFileConfigurationHistoryRepository(ILogger<JsonFileConfigurationHistoryRepository> logger)
    {
        _logger = logger;
    }

    public async Task<ConfigurationHistory> LoadAsync(string historyPath, CancellationToken cancellationToken = default)
    {
        if (!File.Exists(historyPath))
        {
            return new ConfigurationHistory();
        }

        string json;
        try
        {
            json = await File.ReadAllTextAsync(historyPath, cancellationToken);
        }
        catch (IOException ex)
        {
            throw new ConfigurationHistoryCorruptException($"Could not read configuration history '{historyPath}': {ex.Message}");
        }

        if (string.IsNullOrWhiteSpace(json))
        {
            throw new ConfigurationHistoryCorruptException($"Configuration history '{historyPath}' exists but is empty. Refusing to treat this as fresh history.");
        }

        HistoryDocument? document;
        try
        {
            document = JsonSerializer.Deserialize<HistoryDocument>(json, SerializerOptions);
        }
        catch (JsonException ex)
        {
            throw new ConfigurationHistoryCorruptException($"Configuration history '{historyPath}' contains invalid JSON: {ex.Message}");
        }

        if (document is null)
        {
            throw new ConfigurationHistoryCorruptException($"Configuration history '{historyPath}' deserialized to null.");
        }

        var duplicateVersions = document.Versions.GroupBy(v => v.Version).FirstOrDefault(g => g.Count() > 1);
        if (duplicateVersions is not null)
        {
            throw new ConfigurationHistoryCorruptException($"Configuration history '{historyPath}' contains duplicate version number {duplicateVersions.Key}.");
        }

        var history = new ConfigurationHistory { ActiveVersion = document.ActiveVersion, LastKnownGoodVersion = document.LastKnownGoodVersion };
        var payloads = new Dictionary<string, Lazy<Payload>>(StringComparer.Ordinal);
        foreach (var record in document.Versions)
        {
            history.Versions.Add(ToSnapshot(historyPath, record, payloads));
        }

        return history;
    }

    public async Task SaveAsync(string historyPath, ConfigurationHistory history, CancellationToken cancellationToken = default)
    {
        var duplicateVersions = history.Versions.GroupBy(v => v.Version).FirstOrDefault(g => g.Count() > 1);
        if (duplicateVersions is not null)
        {
            throw new ConfigurationHistoryCorruptException($"Refusing to save configuration history with duplicate version number {duplicateVersions.Key}.");
        }

        var payloadDirectory = PayloadDirectory(historyPath);
        var document = new HistoryDocument { ActiveVersion = history.ActiveVersion, LastKnownGoodVersion = history.LastKnownGoodVersion };
        foreach (var snapshot in history.Versions)
        {
            document.Versions.Add(new SnapshotRecord
            {
                Version = snapshot.Version,
                CreatedAtUtc = snapshot.CreatedAtUtc,
                SourceReason = snapshot.SourceReason,
                ContentHash = snapshot.ContentHash,
                State = snapshot.State,
                PayloadId = await EnsurePayloadAsync(payloadDirectory, snapshot, cancellationToken),
                EffectiveWireGuardPeerCount = snapshot.EffectiveWireGuardPeerCount,
                EffectiveFirewallRuleCount = snapshot.EffectiveFirewallRuleCount,
                FailureReason = snapshot.FailureReason,
                WireGuardApplied = snapshot.WireGuardApplied,
                FirewallApplied = snapshot.FirewallApplied,
                RollbackTargetVersion = snapshot.RollbackTargetVersion,
                PreviousActiveVersion = snapshot.PreviousActiveVersion
            });
        }

        await Security.SecureFile.WriteAllTextAsync(historyPath, JsonSerializer.Serialize(document, SerializerOptions), cancellationToken);
        DeleteUnreferencedPayloads(payloadDirectory, document);

        _logger.LogInformation("Saved configuration history ({Count} version(s), active={Active}, lastKnownGood={Lkg}) to {Path}",
            history.Versions.Count, history.ActiveVersion, history.LastKnownGoodVersion, historyPath);
    }

    /// <summary>Directory holding the payload files that belong to a history index.</summary>
    public static string PayloadDirectory(string historyPath) => historyPath + ".d";

    private async Task<string> EnsurePayloadAsync(string directory, ConfigurationSnapshot snapshot, CancellationToken cancellationToken)
    {
        // Loaded from this directory and therefore immutable: the file is already there.
        if (snapshot.Peers is LazyList<Peer> lazy && lazy.Directory == directory)
        {
            return lazy.PayloadId;
        }

        if (_written.TryGetValue(snapshot, out var known) && File.Exists(Path.Combine(directory, known + ".json")))
        {
            return known;
        }

        var bytes = JsonSerializer.SerializeToUtf8Bytes(
            new Payload(snapshot.Peers.ToList(), snapshot.Resources.ToList(), snapshot.Policies.ToList()), PayloadOptions);
        var id = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).ToLowerInvariant();
        var path = Path.Combine(directory, id + ".json");
        if (!File.Exists(path))
        {
            await Security.SecureFile.WriteAllBytesAsync(path, bytes, cancellationToken);
        }

        _written.AddOrUpdate(snapshot, id);
        return id;
    }

    private static ConfigurationSnapshot ToSnapshot(string historyPath, SnapshotRecord record, Dictionary<string, Lazy<Payload>> payloads)
    {
        IReadOnlyList<Peer> peers;
        IReadOnlyList<ProtectedResource> resources;
        IReadOnlyList<AccessPolicy> policies;

        if (record.PayloadId is { } id)
        {
            var directory = PayloadDirectory(historyPath);
            var path = Path.Combine(directory, id + ".json");
            if (!IsPayloadId(id) || !File.Exists(path))
            {
                throw new ConfigurationHistoryCorruptException($"Configuration history '{historyPath}' refers to a missing snapshot payload for version {record.Version}.");
            }

            if (!payloads.TryGetValue(id, out var payload))
            {
                payloads[id] = payload = new Lazy<Payload>(() => ReadPayload(path, id), LazyThreadSafetyMode.PublicationOnly);
            }

            peers = new LazyList<Peer>(directory, id, () => payload.Value.Peers);
            resources = new LazyList<ProtectedResource>(directory, id, () => payload.Value.Resources);
            policies = new LazyList<AccessPolicy>(directory, id, () => payload.Value.Policies);
        }
        else if (record is { Peers: not null, Resources: not null, Policies: not null })
        {
            (peers, resources, policies) = (record.Peers, record.Resources, record.Policies);
        }
        else
        {
            throw new ConfigurationHistoryCorruptException($"Configuration history '{historyPath}' has no data for version {record.Version}.");
        }

        return new ConfigurationSnapshot
        {
            Version = record.Version,
            CreatedAtUtc = record.CreatedAtUtc,
            SourceReason = record.SourceReason,
            ContentHash = record.ContentHash,
            State = record.State,
            Peers = peers,
            Resources = resources,
            Policies = policies,
            EffectiveWireGuardPeerCount = record.EffectiveWireGuardPeerCount,
            EffectiveFirewallRuleCount = record.EffectiveFirewallRuleCount,
            FailureReason = record.FailureReason,
            WireGuardApplied = record.WireGuardApplied,
            FirewallApplied = record.FirewallApplied,
            RollbackTargetVersion = record.RollbackTargetVersion,
            PreviousActiveVersion = record.PreviousActiveVersion
        };
    }

    private static Payload ReadPayload(string path, string id)
    {
        try
        {
            var bytes = File.ReadAllBytes(path);
            if (!string.Equals(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)), id, StringComparison.OrdinalIgnoreCase))
            {
                throw new ConfigurationHistoryCorruptException($"Snapshot payload '{path}' does not match its checksum.");
            }

            return JsonSerializer.Deserialize<Payload>(bytes, PayloadOptions)
                   ?? throw new ConfigurationHistoryCorruptException($"Snapshot payload '{path}' deserialized to null.");
        }
        catch (Exception ex) when (ex is IOException or JsonException)
        {
            throw new ConfigurationHistoryCorruptException($"Could not read snapshot payload '{path}': {ex.Message}");
        }
    }

    private static bool IsPayloadId(string id) => id.Length == 64 && id.All(char.IsAsciiHexDigitLower);

    private static void DeleteUnreferencedPayloads(string directory, HistoryDocument document)
    {
        if (!Directory.Exists(directory))
        {
            return;
        }

        var referenced = document.Versions.Select(v => v.PayloadId).ToHashSet(StringComparer.Ordinal);
        foreach (var file in Directory.EnumerateFiles(directory, "*.json"))
        {
            var id = Path.GetFileNameWithoutExtension(file);
            if (IsPayloadId(id) && !referenced.Contains(id))
            {
                try { File.Delete(file); } catch (IOException) { /* retried on the next save */ }
            }
        }
    }

    private sealed record Payload(List<Peer> Peers, List<ProtectedResource> Resources, List<AccessPolicy> Policies);

    private sealed class HistoryDocument
    {
        public int? ActiveVersion { get; set; }
        public int? LastKnownGoodVersion { get; set; }
        public List<SnapshotRecord> Versions { get; set; } = new();
    }

    private sealed class SnapshotRecord
    {
        public required int Version { get; init; }
        public required DateTimeOffset CreatedAtUtc { get; init; }
        public required string SourceReason { get; init; }
        public required string ContentHash { get; init; }
        public ConfigurationState State { get; set; }
        public string? PayloadId { get; set; }

        // Only present in histories written before payloads were split out.
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public List<Peer>? Peers { get; set; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public List<ProtectedResource>? Resources { get; set; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public List<AccessPolicy>? Policies { get; set; }

        public required int EffectiveWireGuardPeerCount { get; init; }
        public required int EffectiveFirewallRuleCount { get; init; }
        public string? FailureReason { get; set; }
        public bool WireGuardApplied { get; set; }
        public bool FirewallApplied { get; set; }
        public int? RollbackTargetVersion { get; set; }
        public int? PreviousActiveVersion { get; set; }
    }

    private sealed class LazyList<T>(string directory, string payloadId, Func<List<T>> load) : IReadOnlyList<T>
    {
        public string Directory => directory;
        public string PayloadId => payloadId;
        public int Count => load().Count;
        public T this[int index] => load()[index];
        public IEnumerator<T> GetEnumerator() => load().GetEnumerator();
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }
}

using Kalkan.Core.Detection;
using Kalkan.Core.Hashing;

namespace Kalkan.Engines.Hash;

/// <summary>Hash veritabanındaki tek bir imza kaydı.</summary>
/// <param name="Hash">Zararlı dosyanın SHA-256 özeti.</param>
/// <param name="ThreatName">Tespit adı.</param>
/// <param name="Severity">Risk seviyesi.</param>
/// <param name="Source">Kaydın geldiği kaynak (ör. "builtin", "user:liste.txt", ileride "malwarebazaar").</param>
public sealed record HashSignature(Sha256Hash Hash, string ThreatName, Severity Severity, string Source);

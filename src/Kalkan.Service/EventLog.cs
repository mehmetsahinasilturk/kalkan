using System.Collections.Concurrent;
using Kalkan.Runtime.Ipc;

namespace Kalkan.Service;

/// <summary>Son olayları bellekte tutan sınırlı halka tampon (arayüz ve <c>kalkan service events</c> için).</summary>
internal sealed class EventLog(int capacity = 500)
{
    private readonly ConcurrentQueue<ProtectionEvent> _events = new();

    /// <summary>Olay ekler; kapasite aşılırsa en eskisi atılır.</summary>
    public void Add(ProtectionEvent item)
    {
        _events.Enqueue(item);
        while (_events.Count > capacity && _events.TryDequeue(out _))
        {
        }
    }

    /// <summary>En yeni <paramref name="count"/> olay (en yeni sonda).</summary>
    public IReadOnlyList<ProtectionEvent> Latest(int count)
    {
        ProtectionEvent[] all = [.. _events];
        return count >= all.Length ? all : all[^Math.Max(count, 0)..];
    }
}

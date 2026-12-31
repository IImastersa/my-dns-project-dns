using System.Collections.Concurrent;

namespace LocalDnsSecurityV3;

public sealed class RateLimiter
{
    private sealed class State
    {
        public Queue<long> Timestamps { get; } = new();
        public object Gate { get; } = new();
    }

    private readonly int _perSecond;
    private readonly ConcurrentDictionary<string, State> _states = new();

    public RateLimiter(int perSecond) => _perSecond = perSecond;

    public bool Allow(string client)
    {
        var state = _states.GetOrAdd(client, _ => new State());
        var now = Environment.TickCount64;
        var cutoff = now - 1000;

        lock (state.Gate)
        {
            while (state.Timestamps.Count > 0 && state.Timestamps.Peek() <= cutoff)
                state.Timestamps.Dequeue();

            if (state.Timestamps.Count >= _perSecond)
                return false;

            state.Timestamps.Enqueue(now);
            return true;
        }
    }
}

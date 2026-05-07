using System.Diagnostics.CodeAnalysis;

namespace DnsLoadBalancer.Services;

/// <summary>
/// SIEVE eviction cache — O(1) get/set, zero allocation on hit path.
///
/// SIEVE algorithm (USENIX FAST '24):
///   - New items enter at the head (MRU end) with Visited = false.
///   - Cache hits mark Visited = true; the entry stays in place.
///   - On eviction the hand sweeps from its current position toward the tail (LRU end),
///     wrapping to head when it reaches the end.
///   - Visited entries are given a second chance (Visited cleared, hand advances).
///   - The first unvisited entry is evicted.
///
/// THREAD SAFETY:
///   All mutations hold <see cref="_lock"/>. The lock scope is minimal: the hot
///   get path sets Visited while holding the lock (the map lookup already requires it).
/// </summary>
internal sealed class SieveCache<TValue>
{
    private sealed class Node
    {
        internal string Key = null!;
        internal TValue Value = default!;
        internal bool Visited;
        internal Node? Newer;   // toward head (MRU)
        internal Node? Older;   // toward tail (LRU)
    }

    private readonly int _capacity;
    private readonly Dictionary<string, Node> _map;
    private readonly Lock _lock = new();

    private Node? _head;   // MRU — new items go here
    private Node? _tail;   // LRU — eviction starts here
    private Node? _hand;   // eviction cursor
    private int _count;

    internal SieveCache(int capacity)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        _capacity = capacity;
        _map = new Dictionary<string, Node>(capacity);
    }

    internal int Count { get { lock (_lock) return _count; } }

    internal bool TryGet(string key, [MaybeNullWhen(false)] out TValue value)
    {
        lock (_lock)
        {
            if (_map.TryGetValue(key, out var node))
            {
                node.Visited = true;
                value = node.Value;
                return true;
            }
        }
        value = default;
        return false;
    }

    internal void Set(string key, TValue value)
    {
        lock (_lock)
        {
            if (_map.TryGetValue(key, out var existing))
            {
                existing.Value = value;
                existing.Visited = true;
                return;
            }

            if (_count >= _capacity)
                Evict();

            var node = new Node { Key = key, Value = value };
            InsertAtHead(node);
            _map[key] = node;
            _count++;
        }
    }

    internal bool TryRemove(string key)
    {
        lock (_lock)
        {
            if (!_map.Remove(key, out var node)) return false;
            if (_hand == node)
                _hand = node.Newer ?? (_tail != node ? _tail : null);
            Unlink(node);
            _count--;
            return true;
        }
    }

    // ── Private helpers ───────────────────────────────────────────────────

    private void Evict()
    {
        // Per the SIEVE paper: hand starts at tail, scans toward head via Newer.
        // When it reaches head (Newer = null), wrap back to tail.
        _hand ??= _tail;

        while (_hand is not null)
        {
            if (_hand.Visited)
            {
                // Second chance — clear the bit and continue toward head.
                _hand.Visited = false;
                _hand = _hand.Newer ?? _tail;
            }
            else
            {
                var victim = _hand;
                _hand = victim.Newer ?? _tail;
                Unlink(victim);
                _map.Remove(victim.Key);
                _count--;
                return;
            }
        }
    }

    private void InsertAtHead(Node node)
    {
        node.Newer = null;
        node.Older = _head;
        if (_head is not null) _head.Newer = node;
        _head = node;
        _tail ??= node;
    }

    private void Unlink(Node node)
    {
        if (node.Newer is not null) node.Newer.Older = node.Older;
        else _head = node.Older;        // node was head

        if (node.Older is not null) node.Older.Newer = node.Newer;
        else _tail = node.Newer;        // node was tail

        node.Newer = null;
        node.Older = null;
    }
}

namespace XrCopilotLab.Intrusion.Mcp.Core.Geo;

/// <summary>
/// Sorted, non-overlapping address ranges, each pointing at one of a few distinct values (a place, a network owner),
/// stored compactly: millions of rows (DB-IP Lite has 7.5 million) must not cost gigabytes on a small VPS. IPv4 ranges
/// are kept as 32-bit numbers, IPv6 as 128-bit; each row holds the index of its value, and equal values are stored once.
/// Fill with <see cref="Add"/>, then <see cref="Seal"/> once; DB-IP's files are already sorted, so sealing them costs
/// no copy. Numbers are those of <see cref="IpScope.ToNumber"/> (IPv4 as ::ffff:a.b.c.d).
/// </summary>
public sealed class CompactRanges<T> where T : notnull
{
    private const ulong V4Prefix = 0xFFFF;

    private readonly Dictionary<T, int> _index = new();
    private readonly List<T> _values = [];
    private readonly Column<uint> _v4 = new();
    private readonly Column<UInt128> _v6 = new();
    private bool _sealed;

    public int Count => _v4.Count + _v6.Count;

    public int DistinctValues => _values.Count;

    /// <summary>One range. A range that is IPv4 at one end and not at the other is not one this file format holds: skipped.</summary>
    public void Add(UInt128 start, UInt128 end, T value)
    {
        if (_sealed) throw new InvalidOperationException("sealed");
        bool s4 = IsV4(start), e4 = IsV4(end);
        if (end < start || s4 != e4) return;
        if (!_index.TryGetValue(value, out var i)) { i = _values.Count; _index[value] = i; _values.Add(value); }
        if (s4) _v4.Add((uint)(start & uint.MaxValue), (uint)(end & uint.MaxValue), i);
        else _v6.Add(start, end, i);
    }

    /// <summary>Sorts the rows if they came out of order and drops the spare capacity and the dictionary.</summary>
    public CompactRanges<T> Seal()
    {
        if (_sealed) return this;
        _v4.Seal();
        _v6.Seal();
        _index.Clear();
        _index.TrimExcess();
        _values.TrimExcess();
        _sealed = true;
        return this;
    }

    /// <summary>The range holding <paramref name="n"/> and its value, if any.</summary>
    public bool TryFind(UInt128 n, out T value, out UInt128 start, out UInt128 end)
    {
        if (!_sealed) Seal();
        value = default!; start = end = default;
        if (IsV4(n))
        {
            var k = (uint)(n & uint.MaxValue);
            var i = _v4.Find(k);
            if (i < 0) return false;
            var offset = (UInt128)V4Prefix << 32;
            (start, end, value) = (offset + _v4.Starts[i], offset + _v4.Ends[i], _values[_v4.Values[i]]);
            return true;
        }
        var j = _v6.Find(n);
        if (j < 0) return false;
        (start, end, value) = (_v6.Starts[j], _v6.Ends[j], _values[_v6.Values[j]]);
        return true;
    }

    private static bool IsV4(UInt128 n) => (n >> 32) == V4Prefix;

    /// <summary>Three parallel growable arrays: starts, ends, value indexes.</summary>
    private sealed class Column<TKey> where TKey : IComparable<TKey>
    {
        public TKey[] Starts = [];
        public TKey[] Ends = [];
        public int[] Values = [];
        public int Count;
        private bool _ordered = true;

        public void Add(TKey start, TKey end, int value)
        {
            if (Count == Starts.Length)
            {
                var size = Math.Max(1024, Count * 2);
                Array.Resize(ref Starts, size); Array.Resize(ref Ends, size); Array.Resize(ref Values, size);
            }
            if (Count > 0 && start.CompareTo(Starts[Count - 1]) < 0) _ordered = false;
            Starts[Count] = start; Ends[Count] = end; Values[Count] = value;
            Count++;
        }

        public void Seal()
        {
            Array.Resize(ref Starts, Count); Array.Resize(ref Ends, Count); Array.Resize(ref Values, Count);
            if (_ordered) return;
            // Rare (DB-IP's files are sorted): sort the starts and carry each row's index along, then rebuild.
            var order = new int[Count];
            for (var i = 0; i < Count; i++) order[i] = i;
            var keys = (TKey[])Starts.Clone();
            Array.Sort(keys, order);
            var ends = new TKey[Count];
            var values = new int[Count];
            for (var i = 0; i < Count; i++) { ends[i] = Ends[order[i]]; values[i] = Values[order[i]]; }
            (Starts, Ends, Values) = (keys, ends, values);
            _ordered = true;
        }

        /// <summary>The row whose range holds <paramref name="key"/>, or -1.</summary>
        public int Find(TKey key)
        {
            var i = Array.BinarySearch(Starts, 0, Count, key);
            if (i < 0) i = ~i - 1;
            return i >= 0 && key.CompareTo(Ends[i]) <= 0 ? i : -1;
        }
    }
}

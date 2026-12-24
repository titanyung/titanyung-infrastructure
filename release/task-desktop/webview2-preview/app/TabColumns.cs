namespace Titanyung.WebView2Preview;

// Every tab belongs to exactly one column, including pages not currently visible.
internal sealed class TabColumns<T>(T initial, int limit) where T : class
{
    internal sealed class Column(T first)
    {
        public List<T> Tabs { get; } = [first];
        public T Selected { get; set; } = first;

        public void Remove(T tab, T? opener = null)
        {
            var index = Tabs.IndexOf(tab);
            Tabs.RemoveAt(index);
            if (Selected == tab && Tabs.Count > 0)
                Selected = opener is not null && Tabs.Contains(opener)
                    ? opener : Tabs[Math.Min(index, Tabs.Count - 1)];
        }
    }

    private readonly List<Column> _columns = [new(initial)];
    public IReadOnlyList<Column> Columns => _columns;
    public T Active { get; private set; } = initial;
    public IEnumerable<T> Tabs => _columns.SelectMany(column => column.Tabs);

    private Column Owner(T tab) => _columns.First(column => column.Tabs.Contains(tab));

    public void Add(T tab, T opener) => Owner(opener).Tabs.Add(tab);

    public void Select(T tab)
    {
        Owner(tab).Selected = tab;
        Active = tab;
    }

    public void Cycle(int step)
    {
        var tabs = Owner(Active).Tabs;
        Select(tabs[(tabs.IndexOf(Active) + step + tabs.Count) % tabs.Count]);
    }

    public void Move(T tab, int targetColumn, int slot)
    {
        var source = Owner(tab);
        var target = _columns[targetColumn];
        // The insertion marker refers to the list *before* removing the source.
        if (source == target && source.Tabs.IndexOf(tab) < slot)
            slot--;
        source.Remove(tab);
        target.Tabs.Insert(slot, tab);
        if (source.Tabs.Count == 0)
            _columns.Remove(source);
        Select(tab);
    }

    public void Close(T tab, T? opener)
    {
        var column = Owner(tab);
        column.Remove(tab, opener);
        if (column.Tabs.Count == 0)
        {
            var index = _columns.IndexOf(column);
            _columns.RemoveAt(index);
            column = _columns[Math.Min(index, _columns.Count - 1)];
        }
        if (Active == tab)
            Active = column.Selected;
    }

    public void Toggle(T tab)
    {
        var source = Owner(tab);
        if (source.Selected == tab)
        {
            if (_columns.Count == 1)
                return;
            var index = _columns.IndexOf(source);
            var neighbor = _columns[index == 0 ? 1 : index - 1];
            if (index == 0)
                neighbor.Tabs.InsertRange(0, source.Tabs);
            else
                neighbor.Tabs.AddRange(source.Tabs);
            _columns.RemoveAt(index);
            if (Active == tab)
                Active = neighbor.Selected;
        }
        else if (_columns.Count < limit)
        {
            source.Remove(tab);
            _columns.Add(new Column(tab));
        }
        else
        {
            // The split picker replaces only the active pane when at the limit.
            var target = Owner(Active);
            if (target != source)
            {
                source.Remove(tab);
                target.Tabs.Add(tab);
            }
            Select(tab);
        }
    }

    public void Merge()
    {
        var first = _columns[0];
        foreach (var column in _columns.Skip(1))
            first.Tabs.AddRange(column.Tabs);
        _columns.RemoveRange(1, _columns.Count - 1);
        first.Selected = Active;
    }
}

using TabButton = Titanyung.WebView2Preview.PageTabs.PageTabButton;

namespace Titanyung.WebView2Preview;

// Keep mouse capture on the pressed button. This gesture never exports data to the
// desktop, creates a second tab, or transfers the WebView between windows.
internal sealed class TabDrag : IDisposable
{
    private readonly List<PageTabs> _strips;
    private readonly Action<TabButton, int, int> _move;
    private readonly System.Windows.Forms.Timer _scroll = new() { Interval = 320 };
    private Control? _handle;
    private TabButton? _source;
    private PageTabs? _target;
    private Point _origin;
    private Point _pointer;

    public TabDrag(List<PageTabs> strips, Action<TabButton, int, int> move)
    {
        _strips = strips;
        _move = move;
        _scroll.Tick += (_, _) =>
        {
            if (_target is null)
                return;
            var point = _target.PointToClient(_pointer);
            if (!_target.ClientRectangle.Contains(point))
                return;
            var x = point.X;
            _target.ScrollAtEdge(x);
            _target.PreviewDrop(x);
        };
    }

    public void Bind(TabButton tab)
    {
        foreach (Control handle in new Control[] { tab.SelectButton, tab })
        {
            handle.MouseDown += (_, e) =>
            {
                if (e.Button != MouseButtons.Left)
                    return;
                Cancel();
                _origin = handle.PointToScreen(e.Location);
                _handle = handle;
                _source = tab;
                handle.Capture = true;
            };
            handle.MouseMove += (_, e) =>
            {
                if (handle != _handle)
                    return;
                var point = handle.PointToScreen(e.Location);
                if (!tab.Dragging)
                {
                    var size = SystemInformation.DragSize;
                    if (new Rectangle(_origin.X - size.Width / 2, _origin.Y - size.Height / 2,
                        size.Width, size.Height).Contains(point))
                        return;
                    tab.Dragging = true;
                }
                Track(point);
                handle.Cursor = _target is null ? Cursors.No : Cursors.SizeWE;
            };
            handle.MouseUp += (_, e) =>
            {
                if (handle != _handle || e.Button != MouseButtons.Left)
                    return;
                if (!tab.Dragging)
                {
                    Cancel();
                    return;
                }
                var slot = Track(handle.PointToScreen(e.Location));
                var column = _target is null ? -1 : _strips.IndexOf(_target);
                Cancel();
                if (column >= 0)
                    _move(tab, column, slot);
            };
            handle.MouseCaptureChanged += (_, _) =>
            {
                if (handle == _handle && !handle.Capture)
                    Cancel();
            };
        }
    }

    private int Track(Point screen)
    {
        _pointer = screen;
        var next = _strips.FirstOrDefault(strip =>
            strip.ClientRectangle.Contains(strip.PointToClient(screen)));
        // Dropping on another pane's page appends to that pane. Only its
        // title strip offers a precise insertion position.
        var append = false;
        if (next is null && _strips.Count > 1 && _strips[0].FindForm() is { } window &&
            window.ClientRectangle.Contains(window.PointToClient(screen)))
        {
            next = _strips.FirstOrDefault(strip =>
            {
                var point = strip.PointToClient(screen);
                return strip != _source?.Parent && point.Y >= strip.Height &&
                    point.X >= 0 && point.X < strip.Width;
            });
            append = next is not null;
        }
        if (next != _target)
        {
            _scroll.Stop();
            _target?.ClearDrop();
            _target = next;
            if (next is not null)
                _scroll.Start();
        }
        return next is null ? -1 : next.PreviewDrop(next.PointToClient(screen).X, append);
    }

    public bool Cancel()
    {
        if (_handle is not { } handle)
            return false;
        _handle = null;
        _scroll.Stop();
        if (_source is not null)
            _source.Dragging = false;
        _source = null;
        _target?.ClearDrop();
        _target = null;
        if (!handle.IsDisposed)
        {
            handle.Cursor = Cursors.Default;
            handle.Capture = false;
        }
        return true;
    }

    public void Dispose()
    {
        Cancel();
        _scroll.Dispose();
    }
}

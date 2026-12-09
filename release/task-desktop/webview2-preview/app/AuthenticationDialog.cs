namespace Titanyung.WebView2Preview;

internal sealed class AuthenticationDialog : Form
{
    private readonly TextBox _username = new() { Dock = DockStyle.Fill };
    private readonly TextBox _password = new() { Dock = DockStyle.Fill, UseSystemPasswordChar = true };

    public AuthenticationDialog(Uri origin)
    {
        Text = "登录网页服务";
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MinimizeBox = false;
        MaximizeBox = false;
        ShowInTaskbar = false;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(420, 184);

        var submit = new Button { Text = "登录", DialogResult = DialogResult.OK, AutoSize = true };
        var cancel = new Button { Text = "取消", DialogResult = DialogResult.Cancel, AutoSize = true };
        AcceptButton = submit;
        CancelButton = cancel;

        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(16),
            ColumnCount = 2,
            RowCount = 4
        };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 72));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 35));
        grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 32));
        grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 32));
        grid.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        var address = new Label
        {
            Text = $"{origin.Scheme}://{PreviewWindow.DisplayHost(origin)}",
            AutoEllipsis = true,
            UseMnemonic = false,
            Dock = DockStyle.Fill
        };
        grid.Controls.Add(address, 0, 0);
        grid.SetColumnSpan(address, 2);
        grid.Controls.Add(new Label { Text = "用户名", AutoSize = true }, 0, 1);
        grid.Controls.Add(_username, 1, 1);
        grid.Controls.Add(new Label { Text = "密码", AutoSize = true }, 0, 2);
        grid.Controls.Add(_password, 1, 2);
        var actions = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false
        };
        actions.Controls.Add(cancel);
        actions.Controls.Add(submit);
        grid.Controls.Add(actions, 0, 3);
        grid.SetColumnSpan(actions, 2);
        Controls.Add(grid);
        ActiveControl = _username;
    }

    public string Username => _username.Text;
    public string Password => _password.Text;
}

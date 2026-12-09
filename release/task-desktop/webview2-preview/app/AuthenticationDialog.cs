namespace Titanyung.WebView2Preview;

internal sealed class AuthenticationDialog : Form
{
    private readonly Font _bodyFont = PreviewTheme.CreateFont(10.5f);
    private readonly Font _headingFont = PreviewTheme.CreateFont(17, FontStyle.Bold);
    private readonly TextBox _username = new() { AccessibleName = "用户名" };
    private readonly TextBox _password = new() { AccessibleName = "密码", UseSystemPasswordChar = true };

    public AuthenticationDialog(Uri origin)
    {
        Text = "登录网页服务";
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MinimizeBox = false;
        MaximizeBox = false;
        ShowInTaskbar = false;
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(496, 336);
        Font = _bodyFont;

        var heading = MakeLabel("此网站要求登录");
        heading.Font = _headingFont;
        var addressLabel = MakeLabel("网站地址");
        var usernameLabel = MakeLabel("用户名");
        var passwordLabel = MakeLabel("密码");
        var address = new TextBox
        {
            Text = $"{origin.Scheme}://{PreviewWindow.DisplayHost(origin)}",
            AccessibleName = "网站地址",
            ReadOnly = true,
            RightToLeft = RightToLeft.No,
            TabStop = false
        };
        var addressField = MakeField(address, 0);
        var usernameField = MakeField(_username, 1);
        var passwordField = MakeField(_password, 2);

        var submit = MakeButton("登录", DialogResult.OK, 0);
        var cancel = MakeButton("取消", DialogResult.Cancel, 1);
        AcceptButton = submit;
        CancelButton = cancel;

        var actions = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            Margin = Padding.Empty,
            TabIndex = 3,
            WrapContents = false
        };
        actions.Controls.Add(submit);
        actions.Controls.Add(cancel);

        var grid = new TableLayoutPanel
        {
            ColumnCount = 1,
            Dock = DockStyle.Fill,
            Padding = new Padding(24, 18, 24, 18),
            RowCount = 8
        };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        foreach (var height in new[] { 35, 20, 53, 21, 53, 21, 57, 40 })
            grid.RowStyles.Add(new RowStyle(SizeType.Absolute, height));
        grid.Controls.Add(heading, 0, 0);
        grid.Controls.Add(addressLabel, 0, 1);
        grid.Controls.Add(addressField, 0, 2);
        grid.Controls.Add(usernameLabel, 0, 3);
        grid.Controls.Add(usernameField, 0, 4);
        grid.Controls.Add(passwordLabel, 0, 5);
        grid.Controls.Add(passwordField, 0, 6);
        grid.Controls.Add(actions, 0, 7);
        Controls.Add(grid);
        ActiveControl = _username;

        ApplyPalette();
        SystemColorsChanged += (_, _) => ApplyPalette();
        submit.GotFocus += (_, _) => StyleButton(submit, primary: true);
        submit.LostFocus += (_, _) => StyleButton(submit, primary: true);
        cancel.GotFocus += (_, _) => StyleButton(cancel, primary: false);
        cancel.LostFocus += (_, _) => StyleButton(cancel, primary: false);

        void ApplyPalette()
        {
            BackColor = PreviewTheme.Window;
            ForeColor = PreviewTheme.Text;
            addressLabel.ForeColor = PreviewTheme.MutedText;
            StyleField(addressField, address, PreviewTheme.Surface);
            StyleField(usernameField, _username, PreviewTheme.Input);
            StyleField(passwordField, _password, PreviewTheme.Input);
            StyleButton(submit, primary: true);
            StyleButton(cancel, primary: false);
            PreviewTheme.ApplyTitleBar(this);
        }
    }

    public string Username => _username.Text;
    public string Password => _password.Text;

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        PreviewTheme.ApplyTitleBar(this);
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing)
        {
            _headingFont.Dispose();
            _bodyFont.Dispose();
        }
    }

    private static Label MakeLabel(string text) => new()
    {
        Dock = DockStyle.Fill,
        Margin = Padding.Empty,
        Text = text,
        TextAlign = ContentAlignment.MiddleLeft,
        UseMnemonic = false
    };

    private static TableLayoutPanel MakeField(TextBox textBox, int tabIndex)
    {
        var frame = new TableLayoutPanel
        {
            ColumnCount = 1,
            Dock = DockStyle.Fill,
            Margin = new Padding(0, 1, 0, 12),
            Padding = new Padding(12, 1, 12, 1),
            RowCount = 3,
            TabIndex = tabIndex
        };
        frame.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        frame.RowStyles.Add(new RowStyle(SizeType.Percent, 50));
        frame.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        frame.RowStyles.Add(new RowStyle(SizeType.Percent, 50));
        textBox.BorderStyle = BorderStyle.None;
        textBox.Dock = DockStyle.Fill;
        textBox.Margin = Padding.Empty;
        frame.Controls.Add(textBox, 0, 1);

        frame.Paint += (_, args) => ControlPaint.DrawBorder(args.Graphics, frame.ClientRectangle,
            textBox.Focused ? PreviewTheme.Focus : PreviewTheme.Border, ButtonBorderStyle.Solid);
        frame.MouseDown += (_, args) =>
        {
            if (args.Button == MouseButtons.Left)
                textBox.Focus();
        };
        textBox.GotFocus += (_, _) => frame.Invalidate();
        textBox.LostFocus += (_, _) => frame.Invalidate();
        return frame;
    }

    private static void StyleField(TableLayoutPanel frame, TextBox textBox, Color background)
    {
        frame.BackColor = background;
        textBox.BackColor = background;
        textBox.ForeColor = PreviewTheme.IsHighContrast && !textBox.ReadOnly
            ? SystemColors.WindowText
            : PreviewTheme.Text;
        frame.Invalidate();
    }

    private static Button MakeButton(string text, DialogResult result, int tabIndex) => new()
    {
        DialogResult = result,
        Margin = new Padding(10, 0, 0, 0),
        Size = new Size(96, 38),
        TabIndex = tabIndex,
        Text = text
    };

    private static void StyleButton(Button button, bool primary)
    {
        if (PreviewTheme.IsHighContrast)
        {
            button.FlatStyle = FlatStyle.System;
            button.BackColor = SystemColors.Control;
            button.ForeColor = SystemColors.ControlText;
            button.UseVisualStyleBackColor = true;
            return;
        }

        button.FlatStyle = FlatStyle.Flat;
        button.UseVisualStyleBackColor = false;
        button.BackColor = primary ? PreviewTheme.Accent : PreviewTheme.Surface;
        button.ForeColor = primary ? PreviewTheme.AccentText : PreviewTheme.Text;
        button.FlatAppearance.BorderColor = button.Focused ? PreviewTheme.Focus :
            primary ? PreviewTheme.Accent : PreviewTheme.Border;
        button.FlatAppearance.MouseOverBackColor = primary ? PreviewTheme.AccentHover : PreviewTheme.SurfaceHover;
        button.FlatAppearance.MouseDownBackColor = primary ? PreviewTheme.AccentPressed : PreviewTheme.SurfacePressed;
    }
}

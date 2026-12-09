# Chrome preview for Windows

This is a separate per-user installer. Its launcher opens the installed Google
Chrome with a dedicated Chrome profile and a local application window. The
preview's home page has same-window links to the task workbench and the official
myTV SUPER Jade channel. The workbench website continues to control its own
links and popups.

Build with the NSIS version used by the desktop release, from this directory:

```sh
makensis -WX -INPUTCHARSET UTF8 launcher.nsi
makensis -WX -INPUTCHARSET UTF8 installer.nsi
```

The preview uses its own installation and uninstall registry entry. Uninstalling
the preview preserves its Chrome profile. This build is for Windows evaluation
and does not establish that the Jade live stream can play.

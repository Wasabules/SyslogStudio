The window's typefaces, in TrueType: Gio does not read the webview's WOFF2. Each under the SIL Open Font License
beside it.

- Nunito (https://github.com/googlefonts/nunito), the webview's face: Regular, Medium and SemiBold, cut from the
  variable font of https://github.com/google/fonts (`ofl/nunito/Nunito[wght].ttf`) at 400, 500 and 600 with
  `fontTools.varLib.instancer`.
- JetBrains Mono 2.304 (https://github.com/JetBrains/JetBrainsMono, release `v2.304`, `fonts/ttf/`): Regular, for
  timestamps, addresses and raw messages.

Kept to what the interface's Latin languages draw, with `fontTools.subset` and every layout feature; Japanese and
Chinese fall back to the system's fonts, which Gio loads when a glyph is missing.

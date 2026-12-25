# Fonts for the local framebuffer terminal

FbTerm selects **Elysium Terminal Mono** for the prompt, numbers and Latin text, and **Elysium Terminal Song** for Chinese. These TrueType fonts contain scalable outlines. The private Fontconfig configuration enables FreeType's grayscale antialiasing, light hinting and outline rendering.

At 16 pixels the first face provides an 8 × 18 cell. A Chinese character occupies two cells. A 1280-pixel display has 160 columns, enough for the 149-column isometric wordmark. The two faces have separately calibrated baselines to accommodate the tops of ASCII brackets and the descenders on fullwidth punctuation.

The Latin face contains 1,316 BMP characters including printable ASCII, diacritics, box drawing and the replacement glyph. The Chinese face contains 7,493 characters, covering the full GB 2312 repertoire, including its 6,763 Han characters, and additional CJK and fullwidth punctuation. The subset is intended for the dashboard and usual Simplified Chinese shell output. Rare characters beyond this coverage require another fallback font.

## Sources and redistribution

* The Latin outlines come from **JetBrains Mono Medium**, release 2.304. The derivative uses a half-em advance and matching outlines for ASCII. Copyright 2020 The JetBrains Mono Project Authors. [Pinned source TTF](https://raw.githubusercontent.com/JetBrains/JetBrainsMono/cd5227bd1f61dff3bbd6c814ceaf7ffd95e947d9/fonts/ttf/JetBrainsMono-Medium.ttf) · [Upstream license](https://raw.githubusercontent.com/JetBrains/JetBrainsMono/cd5227bd1f61dff3bbd6c814ceaf7ffd95e947d9/OFL.txt)
* The Chinese outlines come from **Noto Serif SC**, instantiated at weight 580. The source font credits Adobe, 2017–2024. Copyright 2012 Google Inc. appears in the upstream OFL notice. [Pinned source TTF](https://raw.githubusercontent.com/google/fonts/5bd87dfc525c8a0d1d8529d3684716e00c3fc59a/ofl/notoserifsc/NotoSerifSC%5Bwght%5D.ttf) · [Upstream license](https://raw.githubusercontent.com/google/fonts/5bd87dfc525c8a0d1d8529d3684716e00c3fc59a/ofl/notoserifsc/OFL.txt)

Both derivatives are distributed under the SIL Open Font License 1.1. The package includes the two upstream license files next to its private Fontconfig configuration.

## Regeneration

Use Python with fontTools 4.60.1 and the two pinned source files above. The generator verifies the SHA-256 of both inputs and writes the packaged TTFs to `platform/openwrt/package/elysiumd/files/antialias/fonts/`. A separate destination can be selected with `--out`.

```sh
python -m pip install fonttools==4.60.1
python platform/openwrt/terminal/fonts/antialias/build.py \
    --mono /path/to/JetBrainsMono-Medium.ttf \
    --song '/path/to/NotoSerifSC[wght].ttf'
```

| Packaged file | SHA-256 |
| --- | --- |
| ElysiumTerminalMono.ttf | `d363695a678798780f474323b2b7f069795f53a1a95b58c926bba342f1a6500a` |
| ElysiumTerminalSong.ttf | `b42c1f9f429050c831fe1e2fb5492ca7f1d3402ac8dbc45d6a963742ca40545b` |

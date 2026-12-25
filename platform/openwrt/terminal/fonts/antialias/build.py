"""Build the two outline faces consumed by FbTerm's FreeType renderer.

Requires fontTools 4.60.1. Arguments are the original TTFs, verified below.
See README.md for upstream URLs and the build command.
"""

import argparse
import hashlib
from pathlib import Path

from fontTools import subset
from fontTools.misc.roundTools import otRound
from fontTools.pens.recordingPen import DecomposingRecordingPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont


MONO_SHA256 = "31c92d01a8a08528b718a43addf0ad3df0af2ca4b7b3290a452f70f358e14d3d"
SONG_SHA256 = "050080d9255a86808f2945bffac582b31ef32bc36411ce29563b4961670c66f9"
PACKAGE_FONTS = Path(__file__).resolve().parents[3] / "package/elysiumd/files/antialias/fonts"


def read_face(path, expected_sha):
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected_sha:
        raise ValueError(f"Unexpected source font: {path}")
    return TTFont(path, recalcTimestamp=False)


def gb2312():
    return {
        ord(ch)
        for lead in range(0xA1, 0xF8)
        for trail in range(0xA1, 0xFF)
        for ch in bytes((lead, trail)).decode("gb2312", errors="ignore")
    }


def select_glyphs(font, codepoints):
    options = subset.Options()
    # FbTerm addresses cmap glyphs directly. Layout alternatives, vertical
    # features and hint programs are not needed by its light-hinted renderer.
    options.layout_features = []
    options.hinting = False
    options.name_IDs = ["*"]
    options.name_languages = [0x409]
    options.drop_tables.extend(["BASE", "GDEF", "GPOS", "GSUB", "vhea", "vmtx"])
    selector = subset.Subsetter(options=options)
    selector.populate(unicodes=codepoints)
    selector.subset(font)


def fit_monospace_width(font):
    # One Latin cell spans half the CJK em. Scale ink as well as advance to
    # preserve side bearings. Decompose accents before changing their bases.
    source = font.getGlyphSet()
    outlines = {}
    ascii_names = {name for code, name in font.getBestCmap().items() if 0x21 <= code < 0x7F}
    scale = 0.5 * font["head"].unitsPerEm / font["hmtx"]["A"][0]
    for name in font.getGlyphOrder():
        recording = DecomposingRecordingPen(source)
        source[name].draw(recording)
        pen = TTGlyphPen(None)
        recording.replay(TransformPen(pen, (scale, 0, 0, 1, 0, 0)))
        outlines[name] = pen.glyph()
    for name, glyph in outlines.items():
        font["glyf"][name] = glyph
        width, lsb = font["hmtx"][name]
        width, lsb = otRound(width * scale), otRound(lsb * scale)
        if name in ascii_names:
            glyph.recalcBounds(font["glyf"])
            # Some punctuation overhangs its typographic advance (notably &).
            # Shift the ink inside the terminal cell to keep its thin outer edge.
            shift = max(-glyph.xMin, min(0, width - glyph.xMax))
            glyph.coordinates.translate((shift, 0))
            lsb += shift
        font["hmtx"][name] = width, lsb
    font["OS/2"].xAvgCharWidth = font["head"].unitsPerEm // 2


def finish(font, family, descender, outdir):
    # FbTerm derives each face's baseline from its descender. Latin brackets
    # extend higher; CJK commas extend lower. Both use an 18 px line at 16 ppem.
    units = font["head"].unitsPerEm
    metrics = font["OS/2"]
    metrics.sTypoAscender = font["hhea"].ascent = otRound((1.125 - descender) * units)
    metrics.sTypoDescender = font["hhea"].descent = -otRound(descender * units)
    metrics.sTypoLineGap = font["hhea"].lineGap = 0
    metrics.fsSelection |= 1 << 7  # USE_TYPO_METRICS
    basename = family.replace(" ", "")
    names = font["name"]
    for name_id in (1, 2, 3, 4, 6, 16, 17, 18, 20, 21, 22, 25):
        names.removeNames(nameID=name_id)
    for name_id, value in {1: family, 2: "Regular", 3: basename + "-1", 4: family,
                           6: basename, 16: family, 17: "Regular"}.items():
        names.setName(value, name_id, 3, 1, 0x409)
    if "STAT" in font:
        del font["STAT"]
    font.save(outdir / (basename + ".ttf"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mono", type=Path, required=True)
    parser.add_argument("--song", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=PACKAGE_FONTS)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    mono = read_face(args.mono, MONO_SHA256)
    # FbTerm's cache uses BMP indices. Keep Latin, Greek, Cyrillic and terminal
    # symbols (including box drawing and U+FFFD) for the interactive shell.
    select_glyphs(mono, [c for c in mono.getBestCmap() if 0x20 <= c <= 0xFFFF])
    fit_monospace_width(mono)
    finish(mono, "Elysium Terminal Mono", 0.125, args.out)

    song = read_face(args.song, SONG_SHA256)
    characters = gb2312()
    assert len(characters) == 7445 and characters <= song.getBestCmap().keys()
    characters.update(range(0x3000, 0x3040))  # CJK punctuation
    characters.update(range(0xFF01, 0xFF61))  # Fullwidth ASCII and brackets
    select_glyphs(song, characters)
    instantiateVariableFont(song, {"wght": 580}, inplace=True)
    finish(song, "Elysium Terminal Song", 0.175, args.out)


if __name__ == "__main__":
    main()

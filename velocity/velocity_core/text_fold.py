import unicodedata
from typing import Dict


_CONFUSABLES: Dict[str, str] = {
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0445": "x",
    "\u0443": "y",
    "\u0456": "i",
    "\u0458": "j",
    "\u0455": "s",
    "\u0501": "d",
    "\u051b": "q",
    "\u051d": "w",
    "\u04bb": "h",
    "\u04cf": "l",
    "\u0261": "g",
    "\u0131": "i",
    "\u0410": "A",
    "\u0412": "B",
    "\u0415": "E",
    "\u041a": "K",
    "\u041c": "M",
    "\u041d": "H",
    "\u041e": "O",
    "\u0420": "P",
    "\u0421": "C",
    "\u0422": "T",
    "\u0425": "X",
    "\u0406": "I",
    "\u0408": "J",
    "\u0405": "S",
    "\u0423": "Y",
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
    "\u03bf": "o",
    "\u03bd": "v",
    "\u03b9": "i",
    "\u03b1": "a",
    "\u03c1": "p",
    "\u03c5": "u",
}


def _is_invisible(codepoint: int) -> bool:
    return (
        codepoint in (0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFEFF, 0xFFA0)
        or (0x180B <= codepoint <= 0x180E)
        or (0x200B <= codepoint <= 0x200F)
        or (0x202A <= codepoint <= 0x202E)
        or (0x2060 <= codepoint <= 0x206F)
        or (0xFE00 <= codepoint <= 0xFE0F)
        or (0xFFF9 <= codepoint <= 0xFFFB)
        or (0xE0000 <= codepoint <= 0xE007F)
    )


def fold_text(value: str) -> str:
    if not value:
        return value
    normalized = unicodedata.normalize("NFKD", value)
    out = []
    for ch in normalized:
        cp = ord(ch)
        if cp < 0x80:
            if (cp < 0x20 and ch not in ("\n", "\r", "\t")) or cp == 0x7F:
                continue
            out.append(ch)
            continue
        if _is_invisible(cp):
            continue
        cat = unicodedata.category(ch)
        if cat in ("Mn", "Me"):
            continue
        out.append(_CONFUSABLES.get(ch, ch))
    return "".join(out)


def fold_lower(value: str) -> str:
    return fold_text(value).lower()

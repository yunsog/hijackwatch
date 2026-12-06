#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""hijackwatch 로고 만들기 -> docs/logo/

해태 (Haetae) 로고와 같은 집안 : 색 (먹 / 금 / 크림), 글꼴, 200 x 200 좌표,
반쪽만 그리고 좌우 대칭으로 뒤집어 씀, 글자는 글꼴 윤곽을 path 로 넣음.

그림 = 밤에 지켜보는 부엉이 (앞모습) 가 BGP 경로 (선 + 마디) 위에 앉아 있음.
먹색 몸 + 귀깃, 금색 얼굴판 (두 원 + 아래 하트 끝), 큰 눈 (해태 눈처럼 크림색 빛점),
찌푸린 눈썹 (지켜봄), 가슴 깃 = 금색 호 (해태 갈기의 곱슬 표시와 같은 굵기).
경로 마디 : 왼쪽 크림 (원래 origin), 오른쪽 금 (새로 나타난 origin = 의심).

선 로고 (line_*) : 같은 부엉이를 한 가지 색, 같은 굵기의 선으로만.
아래에 HIJACKWATCH / BGP HIJACK MONITOR 가운데 정렬.

글꼴 = 나눔스퀘어라운드 (SIL OFL, 윤곽 포함 배포 가능).
필요 : fonttools (글자 -> path), cairosvg (PNG, 없으면 SVG 만 만듦)
  pip install --target <폴더> fonttools cairosvg  뒤  PYTHONPATH=<폴더> python3 tools/make_logo.py
"""
import os

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

INK = "#1B2A2F"
GOLD = "#D9A21B"
CREAM = "#FFF6E0"
GRAY = "#5B6770"
GRAY_D = "#A9B7B5"  # 어두운 배경의 부제

FONT_B = "/usr/share/fonts/truetype/nanum/NanumSquareRoundB.ttf"
FONT_R = "/usr/share/fonts/truetype/nanum/NanumSquareR.ttf"

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "logo")

# 몸 윤곽 (귀깃 둘 + 둥근 몸). 가운데 위 (100, 46) 에서 시작해 왼쪽 -> 아래 -> 오른쪽
BODY = ("M100 46 C 88 40, 66 34, 50 12 C 46 32, 36 46, 31 64 "
        "C 22 86, 21 112, 27 134 C 37 166, 66 180, 100 180 "
        "C 134 180, 163 166, 173 134 C 179 112, 178 86, 169 64 "
        "C 164 46, 154 32, 150 12 C 134 34, 112 40, 100 46 Z")
# 경로 (BGP AS path) : 발 아래 가로선, 양 끝 마디
PERCH_Y = 186
# 가슴 깃 호의 가운데 (두 줄, 엇갈림)
FEATHERS = [(76, 152), (100, 156), (124, 152), (88, 166), (112, 166)]


def icon(ring=False):
    """부엉이 (200 x 200 좌표). ring = 크림색 테두리 (어두운 배경용)"""
    # 어두운 배경 : 몸에 크림색 테두리, 경로 선과 마디 테두리도 크림색
    line = CREAM if ring else INK
    s = ""
    if ring:
        s += f'<path d="{BODY}" fill="none" stroke="{CREAM}" stroke-width="8" stroke-linejoin="round"/>\n'
    # 경로 선 (몸 뒤)
    s += f'<path d="M14 {PERCH_Y} H186" stroke="{line}" stroke-width="5" stroke-linecap="round"/>\n'
    s += f'<path d="{BODY}" fill="{INK}"/>\n'
    # 귀깃 안쪽 금색 선
    s += (f'<g fill="none" stroke="{GOLD}" stroke-width="3.2" stroke-linecap="round">'
          f'<path d="M54 26 C 60 38, 70 44, 80 47"/>'
          f'<path d="M146 26 C 140 38, 130 44, 120 47"/></g>\n')
    # 얼굴판 : 두 원 + 아래 하트 끝
    s += (f'<g fill="{GOLD}"><circle cx="70" cy="98" r="34"/><circle cx="130" cy="98" r="34"/>'
          f'<path d="M82 128 Q 100 140 118 128 L 100 104 Z"/></g>\n')
    # 왼쪽 반 : 눈썹 + 눈 (해태 눈처럼 빛점)
    half = (f'<path d="M97 81 C 88 72, 68 69, 52 78" fill="none" stroke="{INK}" '
            f'stroke-width="6.5" stroke-linecap="round"/>'
            f'<circle cx="72" cy="99" r="18" fill="{INK}"/>'
            f'<circle cx="77" cy="94" r="5.5" fill="{CREAM}"/>')
    s += f'<g>{half}</g><g transform="translate(200 0) scale(-1 1)">{half}</g>\n'
    # 부리
    s += f'<path d="M92 108 Q 100 103 108 108 L 100 128 Z" fill="{INK}" stroke="{INK}" stroke-width="2" stroke-linejoin="round"/>\n'
    # 가슴 깃 : 아래로 볼록한 금색 호
    s += f'<g fill="none" stroke="{GOLD}" stroke-width="3.2" stroke-linecap="round">'
    s += "".join(f'<path d="M{x - 7} {y} A7 7 0 0 0 {x + 7} {y}"/>' for x, y in FEATHERS)
    s += "</g>\n"
    # 발톱 (경로를 쥠) + 경로 양 끝 마디
    s += f'<g fill="{GOLD}"><circle cx="84" cy="{PERCH_Y - 3}" r="5"/><circle cx="116" cy="{PERCH_Y - 3}" r="5"/></g>\n'
    s += (f'<circle cx="16" cy="{PERCH_Y}" r="8" fill="{CREAM}" stroke="{line}" stroke-width="4"/>\n'
          f'<circle cx="184" cy="{PERCH_Y}" r="8" fill="{GOLD}" stroke="{line}" stroke-width="4"/>\n')
    return s


def line_icon(color=INK, sw=5):
    """선 로고 부엉이 (200 x 200 좌표). 채우기 없이 같은 굵기의 선만"""
    brow = "M97 77 C 86 66, 66 63, 51 71"
    eye = "M72 87 A12 12 0 1 1 71.9 87"  # 거의 닫힌 원 (path 로 써야 뒤집기가 같음)
    feathers = " ".join(f"M{x - 7} {y} A7 7 0 0 0 {x + 7} {y}" for x, y in FEATHERS)
    disc = "M100 120 C 88 134, 40 132, 38 98 C 36 70, 70 58, 96 76"  # 왼쪽 얼굴판 반
    return (f'<g fill="none" stroke="{color}" stroke-width="{sw}" stroke-linecap="round" stroke-linejoin="round">\n'
            f'<path d="{BODY}"/>\n'
            f'<path d="{disc}"/><path d="{disc}" transform="translate(200 0) scale(-1 1)"/>\n'
            f'<path d="{brow}"/><path d="{brow}" transform="translate(200 0) scale(-1 1)"/>\n'
            f'<path d="{eye}"/><path d="{eye}" transform="translate(200 0) scale(-1 1)"/>\n'
            f'<path d="M93 106 L 100 120 L 107 106"/>\n'
            f'<path d="{feathers}"/>\n'
            f'<path d="M22 {PERCH_Y} H178"/>\n'
            f'<circle cx="15" cy="{PERCH_Y}" r="7"/><circle cx="185" cy="{PERCH_Y}" r="7"/>\n</g>\n')


def text_path(font_file, text, x, y, size, track=0.0):
    """글자를 SVG path 로. x, y = 기준선 왼쪽 끝. (path, 폭) 을 돌려줌"""
    f = TTFont(font_file)
    gs, cmap = f.getGlyphSet(), f.getBestCmap()
    k = size / f["head"].unitsPerEm
    pen, cur = SVGPathPen(gs), 0.0
    for ch in text:
        g = gs[cmap[ord(ch)]]
        g.draw(TransformPen(pen, (k, 0, 0, -k, x + cur, y)))  # 글꼴은 y 가 위로 -> 뒤집음
        cur += g.width * k + track
    return pen.getCommands(), cur - track


def mark_svg(ring=False):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 200">\n{icon(ring)}</svg>\n'


def logo_svg(dark=False):
    """가로 로고 : 부엉이 + hijackwatch + BGP Hijack Monitor"""
    d1, w1 = text_path(FONT_B, "hijackwatch", 222, 118, 76, 1)
    d2, w2 = text_path(FONT_R, "BGP Hijack Monitor", 226, 160, 27, 1.5)
    w = int(222 + max(w1, w2) + 16)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} 200">\n{icon(dark)}'
            f'<path fill="{CREAM if dark else INK}" d="{d1}"/>\n'
            f'<path fill="{GRAY_D if dark else GRAY}" d="{d2}"/>\n</svg>\n')


def line_mark_svg(color=INK):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 200">\n{line_icon(color)}</svg>\n'


def line_logo_svg(dark=False):
    """선 로고 + 아래 가운데 HIJACKWATCH / BGP HIJACK MONITOR"""
    c = CREAM if dark else INK
    w = 400
    # 폭을 먼저 재고 가운데로
    _, w1 = text_path(FONT_B, "HIJACKWATCH", 0, 0, 36, 6)
    _, w2 = text_path(FONT_R, "BGP HIJACK MONITOR", 0, 0, 15, 4.5)
    d1, _ = text_path(FONT_B, "HIJACKWATCH", (w - w1) / 2, 248, 36, 6)
    d2, _ = text_path(FONT_R, "BGP HIJACK MONITOR", (w - w2) / 2, 282, 15, 4.5)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} 300">\n'
            f'<g transform="translate({(w - 200) / 2} 0)">\n{line_icon(c)}</g>\n'
            f'<path fill="{c}" d="{d1}"/>\n<path fill="{c}" d="{d2}"/>\n</svg>\n')


def main():
    os.makedirs(OUT, exist_ok=True)
    files = {
        "hijackwatch_mark.svg": mark_svg(),
        "hijackwatch_mark_dark.svg": mark_svg(ring=True),
        "hijackwatch_logo.svg": logo_svg(),
        "hijackwatch_logo_dark.svg": logo_svg(dark=True),
        "hijackwatch_line_mark.svg": line_mark_svg(),
        "hijackwatch_line_mark_dark.svg": line_mark_svg(CREAM),
        "hijackwatch_line_logo.svg": line_logo_svg(),
        "hijackwatch_line_logo_dark.svg": line_logo_svg(dark=True),
    }
    for name, svg in files.items():
        with open(os.path.join(OUT, name), "w") as fp:
            fp.write(svg)
        print(name)

    try:
        import cairosvg
    except ImportError:
        print("cairosvg 없음 -> PNG 건너뜀")
        return
    # (원본, PNG 이름, 폭 또는 높이)
    pngs = [("hijackwatch_mark.svg", "hijackwatch_mark_512.png", dict(output_width=512)),
            ("hijackwatch_mark.svg", "hijackwatch_mark_64.png", dict(output_width=64)),
            ("hijackwatch_mark_dark.svg", "hijackwatch_mark_dark_512.png", dict(output_width=512)),
            ("hijackwatch_logo.svg", "hijackwatch_logo.png", dict(output_height=400)),
            ("hijackwatch_logo_dark.svg", "hijackwatch_logo_dark.png", dict(output_height=400)),
            ("hijackwatch_line_mark.svg", "hijackwatch_line_mark_512.png", dict(output_width=512)),
            ("hijackwatch_line_mark.svg", "hijackwatch_line_mark_64.png", dict(output_width=64)),
            ("hijackwatch_line_logo.svg", "hijackwatch_line_logo.png", dict(output_width=720)),
            ("hijackwatch_line_logo_dark.svg", "hijackwatch_line_logo_dark.png", dict(output_width=720))]
    for src, dst, size in pngs:
        cairosvg.svg2png(bytestring=files[src].encode(), write_to=os.path.join(OUT, dst), **size)
        print(dst)


if __name__ == "__main__":
    main()

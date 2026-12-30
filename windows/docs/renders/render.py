#!/usr/bin/env python3
"""Source renders of the Windows pages (Paper & Burgundy palette from App.xaml).

These are NOT screenshots of the running WPF app (no Windows desktop here); they are
drawn from the same layout, labels and palette as MainWindow.xaml / Dialogs.cs so the
layout can be reviewed. Regenerate: python3 render.py
"""
from PIL import Image, ImageDraw, ImageFont
import os

OUT = os.path.dirname(os.path.abspath(__file__))
BG0, BG1, BG2 = "#CBCCC6", "#DEDED9", "#BDBEB8"
BURG, DARKBURG, TEXT, MUTED, DIM = "#8E2554", "#6F1840", "#1A1A1A", "#404139", "#62635E"
STROKE, FIELD, WHITE = "#2E2F2C", "#A7A9A4", "#FFFFFF"
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"


def font(size, bold=False, mono=False):
    return ImageFont.truetype(MONO if mono else BOLD if bold else FONT, size)


def wrap(draw, text, f, width):
    words, lines, cur = text.split(), [], ""
    for word in words:
        trial = (cur + " " + word).strip()
        if draw.textlength(trial, font=f) <= width or not cur:
            cur = trial
        else:
            lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)
    return lines


def card(draw, box, fill=BG1):
    draw.rounded_rectangle(box, radius=6, fill=fill, outline=STROKE, width=1)


def button(draw, x, y, text, primary=False, danger=False, min_w=0):
    f = font(13, bold=primary)
    w = max(min_w, int(draw.textlength(text, font=f)) + 32)
    h = 38
    fill = BURG if primary else BG1
    fg = WHITE if primary else ("#B3261E" if danger else TEXT)
    draw.rounded_rectangle([x, y, x + w, y + h], radius=6, fill=fill,
                           outline=BURG if primary else STROKE, width=1)
    draw.text((x + w / 2, y + h / 2), text, font=f, fill=fg, anchor="mm")
    return w


def field(draw, x, y, w, label, value, hint=None, multiline=0):
    draw.text((x, y), label, font=font(12), fill=MUTED)
    y += 20
    h = 72 if multiline else 38
    draw.rounded_rectangle([x, y, x + w, y + h], radius=4, fill=FIELD, outline=STROKE, width=1)
    lines = value.split("\n") if multiline else wrap(draw, value, font(13), w - 20)[:2]
    for i, line in enumerate(lines[:4]):
        draw.text((x + 10, y + 9 + i * 17), line, font=font(13), fill=TEXT)
    y += h
    if hint:
        draw.text((x, y + 3), hint, font=font(11), fill=DIM)
        y += 18
    return y + 10


def dialog(title, subtitle, height=980):
    img = Image.new("RGB", (760, height), BG0)
    d = ImageDraw.Draw(img)
    card(d, [24, 24, 736, height - 24])
    d.ellipse([46, 44, 82, 80], fill="#E8D5DE", outline=BURG, width=2)
    d.text((64, 62), "i", font=font(16, bold=True), fill=BURG, anchor="mm")
    d.text((96, 48), title, font=font(19, bold=True), fill=TEXT)
    y = 92
    for line in wrap(d, subtitle, font(13), 660):
        d.text((46, y), line, font=font(13), fill=MUTED)
        y += 19
    return img, d, y + 10


def footer(img, d, primary="Save"):
    h = img.height
    button(d, 736 - 46 - 120 - 104, h - 24 - 22 - 38, "Cancel", min_w=96)
    button(d, 736 - 46 - 120, h - 24 - 22 - 38, primary, primary=True, min_w=120)


def profiles():
    img = Image.new("RGB", (1120, 780), BG0)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, 232, 780], fill=BG1)
    d.line([232, 0, 232, 780], fill=STROKE)
    d.rounded_rectangle([24, 24, 58, 58], radius=4, fill=BURG)
    d.text((41, 41), "T", font=font(18, bold=True), fill=WHITE, anchor="mm")
    d.text((68, 28), "TIREXNET", font=font(20, bold=True), fill=TEXT)
    d.text((68, 54), "WINDOWS EDITION", font=font(10, mono=True), fill=DIM)
    y = 120
    d.text((32, y), "MENU", font=font(11, mono=True), fill=DIM)
    y += 28
    for item in ["Dashboard", "Profiles", "Account", "Settings", "Logs & diagnostics"]:
        if item == "Profiles":
            d.rounded_rectangle([16, y - 6, 216, y + 34], radius=4, fill=BG0, outline=BURG, width=2)
        d.text((44, y + 4), item, font=font(14), fill=TEXT if item == "Profiles" else MUTED)
        y += 48
    x = 264
    d.text((x, 26), "Profiles", font=font(26, bold=True), fill=TEXT)
    card(d, [x, 76, 1088, 226])
    d.text((x + 16, 90), "IMPORT & ACTIONS", font=font(11, mono=True), fill=DIM)
    labels = ["Paste from clipboard", "Add link…", "Add manually…", "Scan QR…", "Import file…",
              "Ping all", "Smart connect", "Rename", "Edit", "Share / Export…", "Delete"]
    bx, by = x + 16, 116
    for i, label in enumerate(labels):
        f = font(13, bold=(i == 0))
        w = int(d.textlength(label, font=f)) + 32
        if bx + w > 1072:
            bx, by = x + 16, by + 46
        button(d, bx, by, label, primary=(i == 0), danger=(label == "Delete"))
        bx += w + 8
    card(d, [x, 242, 1088, 640])
    rows = [("VL", "VLESS Reality", "Xray · VLESS · Local", "84 ms"),
            ("TD", "Home DNS", "TIREXNET DNS · TIREXNETDNS · Local", "— ms"),
            ("DC", "Cloudflare DNS", "DNS Changer · DNSCHANGER · Local", "— ms"),
            ("SN", "SlipNet DNSTT", "SlipNet · DNSTT · Local", "210 ms")]
    ry = 262
    for code, name, sub, ping in rows:
        d.ellipse([x + 18, ry, x + 64, ry + 46], fill=BG2, outline=STROKE, width=2)
        d.text((x + 41, ry + 23), code, font=font(13, bold=True), fill=TEXT, anchor="mm")
        d.text((x + 80, ry + 4), name, font=font(15, bold=True), fill=TEXT)
        d.text((x + 80, ry + 26), sub, font=font(12), fill=MUTED)
        d.rounded_rectangle([x + 720, ry + 6, x + 800, ry + 40], radius=6, outline=STROKE, width=1)
        d.text((x + 760, ry + 23), ping, font=font(12), fill=MUTED, anchor="mm")
        ry += 72
    card(d, [x, 656, 1088, 740])
    d.text((x + 16, 668), "SELECTED PROFILE", font=font(11, mono=True), fill=DIM)
    d.text((x + 16, 692), "VLESS Reality — Xray · VLESS · Local · 203.0.113.10:443",
           font=font(12), fill=MUTED)
    img.save(os.path.join(OUT, "profiles.png"))


def edit_vless():
    img, d, y = dialog("Edit profile · VLESS",
                       "VLESS — every part of this config is shown below. Unknown or extra "
                       "parts are kept under \"Advanced / Preserved fields\".", height=1120)
    x, w = 46, 668
    y = field(d, x, y, w, "Name", "New Name")
    y = field(d, x, y, w, "Address *", "198.51.100.7", "server.example.com or IP")
    y = field(d, x, y, w, "Port *", "8443")
    y = field(d, x, y, w, "UUID *", "11111111-2222-3333-4444-555555555555")
    y = field(d, x, y, w, "Flow", "xtls-rprx-vision-udp443")
    y = field(d, x, y, w, "Network", "tcp")
    y = field(d, x, y, w, "Security", "reality")
    y = field(d, x, y, w, "SNI (TLS server name)", "cdn.example.org")
    y = field(d, x, y, w, "Public key (Reality)", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    y = field(d, x, y, w, "Short ID (Reality)", "ab12")
    d.text((x, y + 2), "▸  Advanced", font=font(13), fill=MUTED)
    y += 30
    d.text((x, y + 2), "▾  Advanced / Preserved fields", font=font(13, bold=True), fill=BURG)
    y += 30
    y = field(d, x + 18, y, w - 18, "Query parameter \"vendor\"", "still-here",
              "Preserved from the original config; edit or clear it here")
    y = field(d, x + 18, y, w - 18, "URI path", "/custom")
    footer(img, d)
    img.save(os.path.join(OUT, "edit-vless-decoder.png"))


def tirexnet_dns():
    img, d, y = dialog("Edit profile · TIREXNET DNS",
                       "TIREXNET DNS — every part of this config is shown below. "
                       "tirexnet:// DNS config (not a tirexnet://share/ link).", height=1260)
    x, w = 46, 668
    y = field(d, x, y, w, "Profile name", "Home DNS")
    y = field(d, x, y, w, "Tunnel domain *", "t.hrm.qzz.io", "t.hrm.qzz.io")
    y = field(d, x, y, w, "Server public key (pubkey) *", "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
              "Base64url X25519 key from the panel (32 bytes)")
    y = field(d, x, y, w, "User token *", "••••••••••••", "Token from the TIREXNET DNS panel")
    y = field(d, x, y, w, "DNS resolvers *", "8.8.8.8\n1.1.1.1",
              "One resolver per line (IP or IP:port); tried in order", multiline=1)
    y = field(d, x, y, w, "Query types (rotation order) *", "TXT, AAAA, HTTPS",
              "Comma separated: TXT, AAAA, HTTPS, CNAME, MX, SRV, A, NULL")
    y = field(d, x, y, w, "MTU (payload pack limit)", "110")
    y = field(d, x, y, w, "DNS over TCP/53 (dns_tcp)", "auto")
    y = field(d, x, y, w, "Mode", "nin")
    d.text((x, y + 2), "▾  Advanced", font=font(13, bold=True), fill=BURG)
    y += 30
    y = field(d, x + 18, y, w - 18, "Config version (v)", "1")
    y = field(d, x + 18, y, w - 18, "Config tag", "tirexnet")
    y = field(d, x + 18, y, w - 18, "Quota (bytes, 0 = panel decides)", "1073741824")
    y = field(d, x + 18, y, w - 18, "Expiry (unix seconds, 0 = panel decides)", "1893456000")
    footer(img, d)
    img.save(os.path.join(OUT, "tirexnet-dns-decoder.png"))


def qr_scan():
    img, d, y = dialog("Scan QR code",
                       "Choose an image with a QR code, paste one, or start the webcam. "
                       "VLESS, tirexnet:// and every other supported config can be scanned.",
                       height=760)
    x, w = 46, 668
    card(d, [x, y, x + w, y + 330], fill=BG1)
    # QR-like placeholder drawn as modules (not a real code).
    import random
    random.seed(7)
    cell, qx, qy = 11, x + w // 2 - 132, y + 33
    d.rectangle([qx - 16, qy - 16, qx + 24 * cell + 16, qy + 24 * cell + 16], fill=WHITE)
    for row in range(24):
        for col in range(24):
            corner = (row < 7 and col < 7) or (row < 7 and col > 16) or (row > 16 and col < 7)
            if corner:
                ring = row in (0, 6) or col in (0, 6) or (2 <= row <= 4 and 2 <= col <= 4)
                on = ring if row < 7 and col < 7 else random.random() < 0.45
            else:
                on = random.random() < 0.45
            if on:
                d.rectangle([qx + col * cell, qy + row * cell,
                             qx + (col + 1) * cell - 1, qy + (row + 1) * cell - 1], fill=TEXT)
    y += 348
    bx = x
    for label, primary in [("Scan from image…", True), ("Paste image", False), ("Start webcam", False)]:
        bx += button(d, bx, y, label, primary=primary) + 8
    y += 58
    d.text((x, y), "After scanning, the full decoder opens before saving — every part can be checked and edited.",
           font=font(12), fill=MUTED)
    button(d, 736 - 46 - 96, img.height - 24 - 22 - 38, "Cancel", min_w=96)
    img.save(os.path.join(OUT, "scan-qr.png"))


if __name__ == "__main__":
    profiles()
    edit_vless()
    tirexnet_dns()
    qr_scan()
    print("renders written to", OUT)

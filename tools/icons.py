"""Generate desktop icons and the website logo on macOS with librsvg and iconutil."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "desktop/assets"


def render(svg, size, path):
    subprocess.run(["rsvg-convert", "-w", str(size), "-h", str(size), "-o", path],
                   input=svg.encode(), check=True)


def tray_template(left, right):
    # 18 pt canvas. The 160 degree smile shares the connected U's radius and center.
    svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18">'
    for x, solid in [(3, left), (15, right)]:
        style = 'r="2.65" fill="black"' if solid else 'r="2" fill="none" stroke="black" stroke-width="1.5"'
        svg += f'<circle cx="{x}" cy="4" {style}/>'
    arc = "M3 6V9.5a6 6 0 0 0 12 0V6" if left and right else "M3.09115 10.54189a6 6 0 0 0 11.8177 0"
    svg += f'<path d="{arc}" fill="none" stroke="black" stroke-width="2.4" stroke-linecap="round"/>'
    return svg + "</svg>"


def tray_color(left, right, rim="currentColor"):
    # Color brand badge for Windows (SVG view with adaptive rim) and Linux (PNG).
    svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18">'
    if left and right:
        svg += (
            '<defs>'
            '<linearGradient id="bg" x1="0" y1="0" x2=".3" y2="1">'
            '<stop offset="0" stop-color="#12417d"/>'
            '<stop offset=".6" stop-color="#09254b"/>'
            '<stop offset="1" stop-color="#051733"/>'
            '</linearGradient>'
            '<linearGradient id="link" gradientUnits="userSpaceOnUse" x1="4" y1="9" x2="14" y2="9">'
            '<stop offset="0" stop-color="#87eaff"/>'
            '<stop offset=".5" stop-color="#1ce0ed"/>'
            '<stop offset="1" stop-color="#67efa0"/>'
            '</linearGradient>'
            '</defs>'
            '<rect width="18" height="18" rx="4.2" fill="url(#bg)"/>'
            f'<rect x="0.5" y="0.5" width="17" height="17" rx="3.7" fill="none" stroke="{rim}" stroke-width="0.9"/>'
            '<path d="M5.2 6.2V9.6a3.8 3.8 0 0 0 7.6 0V6.2" fill="none" stroke="url(#link)" stroke-width="2.3" stroke-linecap="round"/>'
            '<circle cx="5.2" cy="5.6" r="2.25" fill="#d8fbff"/>'
            '<circle cx="12.8" cy="5.6" r="2.25" fill="#86ffca"/>'
        )
    elif left or right:
        svg += (
            '<defs>'
            '<linearGradient id="bg" x1="0" y1="0" x2=".3" y2="1">'
            '<stop offset="0" stop-color="#13407c"/>'
            '<stop offset="1" stop-color="#061a38"/>'
            '</linearGradient>'
            '</defs>'
            '<rect width="18" height="18" rx="4.2" fill="url(#bg)"/>'
            f'<rect x="0.5" y="0.5" width="17" height="17" rx="3.7" fill="none" stroke="{rim}" stroke-width="0.9"/>'
        )
        for x, solid in [(5.2, left), (12.8, right)]:
            style = 'r="2.25" fill="#ffcf4d"' if solid else 'r="1.75" fill="none" stroke="#80def0" stroke-width="1.35"'
            svg += f'<circle cx="{x}" cy="5.6" {style}/>'
        svg += '<path d="M5.43 10.9a3.8 3.8 0 0 0 7.14 0" fill="none" stroke="#75e3f2" stroke-width="2.1" stroke-linecap="round"/>'
    else:
        svg += (
            '<defs>'
            '<linearGradient id="bg" x1="0" y1="0" x2=".3" y2="1">'
            '<stop offset="0" stop-color="#475569"/>'
            '<stop offset="1" stop-color="#293548"/>'
            '</linearGradient>'
            '</defs>'
            '<rect width="18" height="18" rx="4.2" fill="url(#bg)"/>'
            f'<rect x="0.5" y="0.5" width="17" height="17" rx="3.7" fill="none" stroke="{rim}" stroke-opacity="0.75" stroke-width="0.9"/>'
            '<circle cx="5.2" cy="5.6" r="1.75" fill="none" stroke="#cbd5e1" stroke-width="1.35"/>'
            '<circle cx="12.8" cy="5.6" r="1.75" fill="none" stroke="#cbd5e1" stroke-width="1.35"/>'
            '<path d="M5.43 10.9a3.8 3.8 0 0 0 7.14 0" fill="none" stroke="#cbd5e1" stroke-width="2.1" stroke-linecap="round"/>'
        )
    return svg + "</svg>"


def main():
    artwork = (ASSETS / "Icon.svg").read_text()
    (ROOT / "website/logo.svg").write_text(artwork)
    render(artwork, 1024, ASSETS / "Icon.png")
    # Legacy ICNS includes the macOS optical margin. Windows uses the full artwork.
    mac = artwork.replace('viewBox="0 0 100 100"', 'viewBox="-12.5 -12.5 125 125"')
    with tempfile.TemporaryDirectory() as tmp:
        icons = Path(tmp) / "AppIcon.iconset"
        icons.mkdir()
        for pt in (16, 32, 128, 256, 512):
            for scale in (1, 2):
                suffix = "@2x" if scale == 2 else ""
                render(mac, pt * scale, icons / f"icon_{pt}x{pt}{suffix}.png")
        subprocess.run(["iconutil", "-c", "icns", icons, "-o", ASSETS / "AppIcon.icns"], check=True)
    for name, left, right in [("Idle", False, False), ("Busy", True, False),
                              ("BusyRight", False, True), ("Connected", True, True)]:
        render(tray_template(left, right), 72, ASSETS / f"Tray{name}.png")
        (ASSETS / f"TrayColor{name}.svg").write_text(tray_color(left, right) + "\n")
        render(tray_color(left, right, rim="rgba(255,255,255,0.16)"), 32, ASSETS / f"TrayColor{name}.png")


if __name__ == "__main__":
    main()

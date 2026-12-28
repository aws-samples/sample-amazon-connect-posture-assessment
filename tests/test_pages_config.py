"""Guards for the GitHub Pages site configuration in ``_config.yml``."""

import importlib.util
import re
import struct
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "_config.yml"
MARKDOWN_LINK = re.compile(r"\]\(([^)\s]+)\)")
# Pages the site exists to serve; excluding any of these would break the README links.
REQUIRED_PUBLISHED = ("README.md", "LICENSE", "docs", "examples", "cloudformation")
# Source and tooling files that must not be indexed as part of the docs site.
REQUIRED_EXCLUDED = (
    "amazon_connect_assessment",
    "frontend",
    "scripts",
    "tests",
    "AGENTS.md",
    "CLAUDE.md",
)


def _load_config() -> dict:
    return yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))


def _excluded_paths(config: dict) -> list[Path]:
    return [(REPO_ROOT / entry.rstrip("/")).resolve() for entry in config["exclude"]]


def _is_under(path: Path, roots: list[Path]) -> bool:
    return any(path == root or path.is_relative_to(root) for root in roots)


def _png_size(path: Path) -> tuple[int, int]:
    # The IHDR chunk always follows the 8-byte signature; width and height are its
    # first two big-endian uint32 fields (bytes 16-24 of the file).
    header = path.read_bytes()[:24]
    assert header[:8] == b"\x89PNG\r\n\x1a\n", f"{path} is not a PNG"
    return struct.unpack(">II", header[16:24])


def test_config_enables_seo_tags_sitemap_and_large_card():
    config = _load_config()

    assert {"jekyll-seo-tag", "jekyll-sitemap"} <= set(config["plugins"])
    assert config["twitter"]["card"] == "summary_large_image"
    assert config["title"] == "Amazon Connect Customer Posture Assessment Tool"
    assert config["description"].strip()


def test_config_url_matches_project_homepage():
    config = _load_config()
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    homepage = pyproject["project"]["urls"]["Homepage"]

    assert f"{config['url']}{config['baseurl']}/" == homepage


def test_social_card_exists_at_large_card_size():
    image_path = REPO_ROOT / _load_config()["image"].lstrip("/")

    assert image_path.is_file()
    assert _png_size(image_path) == (1200, 630)
    assert not _is_under(image_path.resolve(), _excluded_paths(_load_config()))


def test_exclude_list_hides_source_but_keeps_published_docs():
    excluded = _excluded_paths(_load_config())

    for name in REQUIRED_EXCLUDED:
        assert _is_under((REPO_ROOT / name).resolve(), excluded), f"{name} is published"
    for name in REQUIRED_PUBLISHED:
        assert not _is_under((REPO_ROOT / name).resolve(), excluded), f"{name} is excluded"


def test_published_markdown_does_not_link_into_excluded_paths():
    # Regression guard: README.md links to cloudformation/, so excluding that folder
    # would turn the IAM policy download into a 404 on the Pages site.
    excluded = _excluded_paths(_load_config())
    published_markdown = [
        path
        for path in [*REPO_ROOT.glob("*.md"), *(REPO_ROOT / "docs").rglob("*.md")]
        if not _is_under(path.resolve(), excluded)
    ]
    broken = []
    for doc in published_markdown:
        for target in MARKDOWN_LINK.findall(doc.read_text(encoding="utf-8")):
            if target.startswith("#") or re.match(r"^[a-z][a-z0-9+.-]*:", target):
                continue
            resolved = (doc.parent / target.split("#", 1)[0]).resolve()
            if _is_under(resolved, excluded):
                broken.append(f"{doc.relative_to(REPO_ROOT)} -> {target}")

    assert broken == []


def _load_capture_script():
    spec = importlib.util.spec_from_file_location(
        "capture_screenshots", REPO_ROOT / "scripts" / "capture_screenshots.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_social_card_crops_the_top_of_the_capture(tmp_path):
    image_module = pytest.importorskip("PIL.Image")
    capture = _load_capture_script()
    # 1440 wide maps to a 756 px tall crop (1440 * 630 / 1200); everything below is blue.
    source = tmp_path / "full.png"
    full = image_module.new("RGB", (1440, 3000), "blue")
    full.paste("red", (0, 0, 1440, 756))
    full.save(source)
    card_path = tmp_path / "card.png"

    capture._write_social_card(source, card_path, image_module)

    with image_module.open(card_path) as card:
        assert card.size == capture.SOCIAL_CARD_SIZE
        assert card.getpixel((600, 0)) == (255, 0, 0)
        assert card.getpixel((600, 629)) == (255, 0, 0)

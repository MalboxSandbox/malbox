import io
import shutil
import zipfile

import pytest

import unpack_core as core


def test_candidates_order_matches_rust():
    params = {"passwords": ["p1"], "default_passwords": ["infected", "p1"]}
    shared = {"passwords": ["s1"]}
    assert core.candidates(params, shared, "inv.pw9.zip") == [
        "s1",
        "p1",
        "infected",
        "inv",
        "inv.pw9",
        "inv.pw9.zip",
    ]


def test_candidates_skip_non_strings_and_cap():
    params = {"passwords": ["", 3, None, *[f"p{i}" for i in range(300)]]}
    out = core.candidates(params, {"passwords": "not-a-list"}, None)
    assert out[0] == "p0"
    assert len(out) == core.MAX_CANDIDATES


def test_harvest_keyword():
    assert "Secr3t!" in core.harvest("Hello,\nThe password is: Secr3t!\nRegards")


def test_harvest_long_text_only_keywords():
    text = " ".join(["word"] * 299 + ["pwd=abc123"])
    assert core.harvest(text) == ["abc123"]


def test_heuristic_view_verdict():
    view = core.heuristic_view(
        [(core.PASSWORD_PROTECTED, "password: x"), (core.COMPILED_SCRIPT, "autoit")]
    )
    assert view.suspicious and view.score == 30
    assert view.labels == ["password-protected", "compiled-script"]
    truncated = core.heuristic_view([(core.TRUNCATED, "artifact limit")])
    assert not truncated.suspicious and truncated.score == 0
    assert core.heuristic_view([]) is None


def test_heuristic_details_capped():
    view = core.heuristic_view([(core.PASSWORD_FAILED, f"e{i}") for i in range(12)])
    assert view.rows[0]["details"].endswith("e9; …+2 more")


def test_pdf_decrypts_with_candidate(tmp_path):
    pikepdf = pytest.importorskip("pikepdf", exc_type=ImportError)
    src = tmp_path / "doc.pdf"
    with pikepdf.new() as doc:
        doc.add_blank_page()
        doc.save(src, encryption=pikepdf.Encryption(user="infected", owner="owner"))

    result = core.pdf(str(src), "doc.pdf", ["nope", "infected"], str(tmp_path))
    [child] = result.children
    assert (child.name, child.relation) == ("doc.decrypted.pdf", "unpacked")
    with pikepdf.open(child.path) as out:
        assert not out.is_encrypted
    assert result.facts["password used"] == "infected"
    assert [h for h, _ in result.hits] == [core.PASSWORD_PROTECTED]


def test_pdf_wrong_password_fails(tmp_path):
    pikepdf = pytest.importorskip("pikepdf", exc_type=ImportError)
    src = tmp_path / "doc.pdf"
    with pikepdf.new() as doc:
        doc.add_blank_page()
        doc.save(src, encryption=pikepdf.Encryption(user="infected", owner="owner"))
    result = core.pdf(str(src), "doc.pdf", ["nope"], str(tmp_path))
    assert result.children == []
    assert [h for h, _ in result.hits] == [core.PASSWORD_FAILED]


def test_cart_round_trip(tmp_path):
    cart = pytest.importorskip("cart", exc_type=ImportError)
    packed = io.BytesIO()
    cart.pack_stream(io.BytesIO(b"MZ payload"), packed, {"name": "evil.exe"})
    src = tmp_path / "evil.exe.cart"
    src.write_bytes(packed.getvalue())

    [child] = core.cart(str(src), src.name).children
    assert (child.name, child.data, child.relation) == (
        "evil.exe",
        b"MZ payload",
        "unpacked",
    )


def test_office_decrypts_encrypted_docx(tmp_path):
    pytest.importorskip("msoffcrypto", exc_type=ImportError)
    from msoffcrypto.format.ooxml import OOXMLFile

    if not hasattr(OOXMLFile, "encrypt"):
        pytest.skip("msoffcrypto cannot encrypt OOXML")
    plain = io.BytesIO()
    with zipfile.ZipFile(plain, "w") as z:
        z.writestr(
            "[Content_Types].xml",
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        )
        # msoffcrypto 6.1 mis-encrypts packages shorter than one 4 KiB segment.
        z.writestr("word/document.xml", "<w:document/>" + " " * 5000)
    src = tmp_path / "doc.docx"
    with open(src, "wb") as out:
        OOXMLFile(io.BytesIO(plain.getvalue())).encrypt("infected", out)

    result = core.office(str(src), "doc.docx", ["nope", "infected"])
    [child] = result.children
    assert child.data == plain.getvalue()
    assert (core.OFFICE_PASSWORD_REMOVED, "password: infected") in result.hits


def test_gpg_symmetric_decrypts(tmp_path):
    gnupg = pytest.importorskip("gnupg", exc_type=ImportError)
    if shutil.which("gpg") is None:
        pytest.skip("gpg not installed")
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    enc = gnupg.GPG(gnupghome=str(home)).encrypt(
        b"secret payload", recipients=None, symmetric=True, passphrase="infected"
    )
    assert enc.ok, enc.status
    src = tmp_path / "payload.bin.gpg"
    src.write_bytes(enc.data)
    work = tmp_path / "work"
    work.mkdir()

    result = core.gpg(str(src), src.name, ["nope", "infected"], str(work))
    [child] = result.children
    assert child.name == "payload.bin"
    assert open(child.path, "rb").read() == b"secret payload"
    assert result.facts["password used"] == "infected"


def test_executable_without_markers_is_empty(tmp_path):
    src = tmp_path / "plain.exe"
    data = b"MZ" + b"\0" * 1022
    src.write_bytes(data)
    result = core.executable(str(src), data, ["infected"], str(tmp_path))
    assert result.is_empty()

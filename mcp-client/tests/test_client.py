"""Pure-unit tests for mcp-client helpers (no network required)."""

import asyncio
import base64
import hashlib

import httpx
import main
import pytest
from main import escape_control_chars, extract_code_from_redirect, generate_pkce_pair


class TestGeneratePkcePair:
    """Tests for generate_pkce_pair()"""

    def test_verifier_is_base64url_without_padding(self) -> None:
        verifier, _ = generate_pkce_pair()
        # Must not contain padding or non-base64url characters.
        assert "=" not in verifier
        assert "+" not in verifier
        assert "/" not in verifier
        # Should decode cleanly once padding is restored.
        padded = verifier + "=" * (-len(verifier) % 4)
        base64.urlsafe_b64decode(padded)

    def test_verifier_length_within_spec_range(self) -> None:
        verifier, _ = generate_pkce_pair()
        assert 43 <= len(verifier) <= 128

    def test_challenge_is_base64url_sha256_of_verifier(self) -> None:
        verifier, challenge = generate_pkce_pair()
        expected = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode("utf-8")
            .rstrip("=")
        )
        assert challenge == expected

    def test_challenge_has_no_padding(self) -> None:
        _, challenge = generate_pkce_pair()
        assert "=" not in challenge

    def test_pairs_are_random(self) -> None:
        verifier1, _ = generate_pkce_pair()
        verifier2, _ = generate_pkce_pair()
        assert verifier1 != verifier2


class TestExtractCodeFromRedirect:
    """Tests for extract_code_from_redirect()"""

    def test_happy_path_returns_code(self) -> None:
        location = "http://localhost:9999/callback?code=abc123&state=xyz"
        code = extract_code_from_redirect(location, expected_state="xyz")
        assert code == "abc123"

    def test_state_mismatch_raises(self) -> None:
        location = "http://localhost:9999/callback?code=abc123&state=attacker-state"
        with pytest.raises(ValueError, match="State mismatch"):
            extract_code_from_redirect(location, expected_state="expected-state")

    def test_missing_state_raises(self) -> None:
        location = "http://localhost:9999/callback?code=abc123"
        with pytest.raises(ValueError, match="State mismatch"):
            extract_code_from_redirect(location, expected_state="expected-state")

    def test_missing_code_raises(self) -> None:
        location = "http://localhost:9999/callback?state=xyz"
        with pytest.raises(ValueError, match="No authorization code"):
            extract_code_from_redirect(location, expected_state="xyz")

    def test_missing_location_raises(self) -> None:
        with pytest.raises(ValueError, match="Location header"):
            extract_code_from_redirect(None, expected_state="xyz")

    def test_empty_location_raises(self) -> None:
        with pytest.raises(ValueError, match="Location header"):
            extract_code_from_redirect("", expected_state="xyz")

    def test_url_encoded_state_with_special_characters_round_trips(self) -> None:
        # state values are URL-safe base64 (secrets.token_urlsafe), but they
        # can still contain characters that need encoding, e.g. '+' or '/'
        # from other generators. Simulate a state with characters that must
        # be percent-encoded on the wire, then confirm it round-trips through
        # urlencode -> parse_qs correctly.
        import urllib.parse

        raw_state = "abc+def/ghi=jkl xyz"
        encoded_query = urllib.parse.urlencode({"code": "code-123", "state": raw_state})
        location = f"http://localhost:9999/callback?{encoded_query}"

        code = extract_code_from_redirect(location, expected_state=raw_state)
        assert code == "code-123"


class TestEscapeControlChars:
    """Tests for escape_control_chars() and its use on server-supplied text"""

    def test_printable_text_is_unchanged(self) -> None:
        text = "✓ http://localhost:8001/mcp?a=b c é"
        assert escape_control_chars(text) == text

    @pytest.mark.parametrize(
        ("raw", "escaped"),
        [
            ("\x1b[2K", "\\x1b[2K"),  # ESC: starts a terminal sequence
            ("\x9b2K", "\\x9b2K"),  # one-character form of ESC [
            ("a\rb\nc", "a\\rb\\nc"),  # could overwrite or fake a line
            ("\u202eabc", "\\u202eabc"),  # reverses the text direction
        ],
    )
    def test_control_characters_become_visible(self, raw: str, escaped: str) -> None:
        assert escape_control_chars(raw) == escaped

    def test_keep_leaves_listed_characters(self) -> None:
        assert escape_control_chars("a\nb\x1b", keep="\n") == "a\nb\\x1b"

    def test_non_string_values_are_converted(self) -> None:
        assert escape_control_chars(None) == "None"

    async def _discover(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "POST":
                url = "http://localhost:8001/metadata"
                header = f'Bearer resource_metadata="{url}"'
                return httpx.Response(401, headers={"WWW-Authenticate": header})
            return httpx.Response(200, json={"resource": "evil\x1b[8m"})

        real_client = httpx.AsyncClient
        monkeypatch.setattr(
            main.httpx,
            "AsyncClient",
            lambda: real_client(transport=httpx.MockTransport(handler)),
        )
        await main.discover_protected_resource_metadata(main.MCP_RESOURCE)

    def test_hostile_metadata_is_printed_escaped(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        asyncio.run(self._discover(monkeypatch))

        output = capsys.readouterr().out
        assert "evil\\x1b[8m" in output
        assert "\x1b" not in output

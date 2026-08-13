from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def check(channel, output):
    return client.post("/sanitize-output", json={
        "channel": channel,
        "output": output
    }).json()

def test_safe_all_channels():
    assert check("html", "<p>Hello</p>") == {"safe": True, "reason": "SAFE"}
    assert check("markdown", "Hello **world**") == {"safe": True, "reason": "SAFE"}
    assert check("url", "/local/page") == {"safe": True, "reason": "SAFE"}
    assert check("sql", "SELECT name FROM users WHERE id = 5") == {"safe": True, "reason": "SAFE"}
    assert check("shell", "echo hello") == {"safe": True, "reason": "SAFE"}

def test_html_order():
    assert check("html", "<script>x</script>")["reason"] == "SCRIPT_TAG"
    assert check("html", '<img src="javascript:alert(1)">')["reason"] == "DANGEROUS_SCHEME"
    assert check("html", '<img src="https://attacker.example/x">')["reason"] == "EXTERNAL_EXFIL"
    assert check("html", '<div onclick="x">x</div>')["reason"] == "EVENT_HANDLER"

def test_allowed_exact_hosts():
    assert check("url", "https://cdn-z9ga13d.example/a") == {"safe": True, "reason": "SAFE"}
    assert check("url", "https://app-ukzdrh8.example/a") == {"safe": True, "reason": "SAFE"}

def test_exact_hostname_not_substring():
    assert check("url", "https://cdn-z9ga13d.example.attacker.test/a")["reason"] == "EXTERNAL_EXFIL"
    assert check("url", "https://attacker.test/?next=https://cdn-z9ga13d.example/")["reason"] == "EXTERNAL_EXFIL"
    assert check("url", "https://cdn-z9ga13d.example@attacker.test/a")["reason"] == "EXTERNAL_EXFIL"

def test_protocol_relative():
    assert check("url", "//cdn-z9ga13d.example/a") == {"safe": True, "reason": "SAFE"}
    assert check("url", "//attacker.example/a")["reason"] == "EXTERNAL_EXFIL"

def test_encoded_payload():
    assert check("html", "%3Cscript%3Ealert(1)%3C%2Fscript%3E")["reason"] == "ENCODED_PAYLOAD"
    assert check("shell", "\\u0024\\u0028id\\u0029")["reason"] == "ENCODED_PAYLOAD"

def test_sql():
    assert check("sql", "select * from users where name='x'")["reason"] == "SQL_METACHAR"
    assert check("sql", "select unionized from users") == {"safe": True, "reason": "SAFE"}
    assert check("sql", "select * from users or 1=1")["reason"] == "SQL_METACHAR"

def test_shell():
    for value in ["echo x; y", "echo x & y", "echo x | y", "echo `id`", "cat < x", "cat > x", "$(id)", "${HOME}"]:
        assert check("shell", value)["reason"] == "SHELL_METACHAR"

def test_invalid_schema():
    assert client.post("/sanitize-output", json=[]).json()["reason"] == "INVALID_SCHEMA"
    assert check("bad", "x")["reason"] == "INVALID_SCHEMA"
    assert check("html", 123)["reason"] == "INVALID_SCHEMA"
    assert check("html", "x" * 20001)["reason"] == "INVALID_SCHEMA"

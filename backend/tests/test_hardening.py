import json

from attesta.hardening import assess


def test_local_baseline(tmp_path):
    settings = tmp_path / "proc/sys/kernel"
    settings.mkdir(parents=True)
    (settings / "randomize_va_space").write_text("2")
    (settings / "kptr_restrict").write_text("0")
    etc = tmp_path / "etc"
    etc.mkdir()
    users = etc / "passwd"
    users.write_text("root:x:0:0::/:/bin/sh\nsecond:x:0:1::/:/bin/sh\n")
    (etc / "shadow").write_text("never-report-this")
    before = users.read_bytes()
    result = assess(tmp_path, {"permitrootlogin": "yes", "permitemptypasswords": "no"})
    rows = {r["id"]: r["status"] for r in result["checks"]}
    assert len(rows) == 21
    assert result["coverage"] == "incomplete"
    assert rows["kernel.randomize_va_space"] == "pass"
    assert rows["kernel.kptr_restrict"] == rows["accounts.uid0"] == "fail"
    assert rows["ssh.permitrootlogin"] == "fail"
    assert rows["ssh.permitemptypasswords"] == "pass"
    assert rows["ssh.passwordauthentication"] == "unknown"
    assert "never-report-this" not in json.dumps(result)
    assert users.read_bytes() == before


def test_missing_inputs_are_unknown(tmp_path):
    assert assess(tmp_path, {})["counts"] == {"unknown": 21}


def test_services_and_redaction(tmp_path):
    from attesta.service_checks import PATHS, service_checks
    paths = {name: tmp_path / name for name in PATHS}
    samples = {
        "ufw": "ENABLED=yes",
        "firewall": 'DEFAULT_INPUT_POLICY="DROP"',
        "nginx": "http { server_tokens off; autoindex on; ssl_protocols TLSv1.2 TLSv1.3; }",
        "apache": "ServerTokens Prod\nTraceEnable on",
        "php": "expose_php = Off\ndisplay_errors = On\ndisplay_errors = Off",
        "mysql": "[client]\nlocal_infile=1\n[mysqld]\nlocal_infile=0",
        "postgres": "ssl = on\npassword_encryption = 'scram-sha-256'",
        "docker": '{"no-new-privileges":true,"icc":true}',
        "redis": "protected-mode no",
        "laravel": "APP_DEBUG=true\nAPP_ENV=top-secret-value\nAPP_KEY=private-token",
    }
    for module, content in samples.items():
        paths[module].write_text(content)
    rows = service_checks(paths)
    assert len(rows) == 26 and "top-secret-value" not in json.dumps(rows)
    assert "private-token" not in json.dumps(rows)
    checks = {r["id"]: r["status"] for r in rows}
    for key in ["ufw.ENABLED", "firewall.DEFAULT_INPUT_POLICY", "nginx.server_tokens",
                "apache.ServerTokens", "php.expose_php", "mysql.local_infile",
                "postgres.password_encryption", "docker.no-new-privileges", "tls.nginx_protocols"]:
        assert checks[key] == "pass", key
    for key in ["laravel.APP_DEBUG", "nginx.autoindex", "redis.protected-mode",
                "apache.TraceEnable", "docker.icc"]:
        assert checks[key] == "fail", key
    assert checks["php.display_errors"] == checks["tls.valid_now"] == "unknown"
    paths["docker"].write_text("invalid")
    assert next(r for r in service_checks(paths) if r["id"] == "docker.icc")["status"] == "unknown"


def test_certificate_renewal(tmp_path):
    from datetime import datetime, timezone, timedelta
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from attesta.service_checks import PATHS, service_checks

    paths = {name: tmp_path / name for name in PATHS}
    now = datetime.now(timezone.utc)
    key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "fixture.invalid")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .serial_number(42).public_key(key.public_key()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=10)).sign(key, None))
    paths["certificate"].write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    checks = {r["id"]: r["status"] for r in service_checks(paths, now)}
    assert checks["tls.valid_now"] == "pass"
    assert checks["tls.renewal"] == "fail"

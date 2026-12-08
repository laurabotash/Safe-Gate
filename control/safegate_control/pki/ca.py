"""Модуль управления сертификатами (PKI).

Создаёт собственный корневой сертификат шлюза «SafeGate Root CA».
Им mitmproxy подписывает сертификаты ИИ-сервисов при TLS-инспекции,
поэтому на рабочие станции устанавливается только он.

Файлы в папке PKI (формат, который понимает mitmproxy):
    mitmproxy-ca.pem       — закрытый ключ + сертификат (только для шлюза, права 600)
    mitmproxy-ca-cert.pem  — сертификат (PEM)
    mitmproxy-ca-cert.cer  — сертификат для Windows (DER)
    safegate-root-ca.crt   — сертификат для Ubuntu и браузеров (PEM)

Команды:
    python -m safegate_control.pki init  [--dir PKI] [--force]
    python -m safegate_control.pki info  [--dir PKI]
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

DEFAULT_DIR = Path(__file__).resolve().parents[2] / "pki"
CA_NAME = "SafeGate Root CA"


def create_ca(directory: Path, force: bool = False, days: int = 3650) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    key_file = directory / "mitmproxy-ca.pem"
    if key_file.exists() and not force:
        raise FileExistsError(f"корневой сертификат уже есть: {key_file} (для замены — --force)")

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, CA_NAME),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SafeGate"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "KG"),
    ])
    now = dt.datetime.now(dt.timezone.utc)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=True, crl_sign=True,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(ski, critical=False)
        .sign(key, hashes.SHA256())
    )

    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    key_file.write_bytes(key_pem + cert_pem)
    os.chmod(key_file, 0o600)
    (directory / "mitmproxy-ca-cert.pem").write_bytes(cert_pem)
    (directory / "mitmproxy-ca-cert.cer").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    (directory / "safegate-root-ca.crt").write_bytes(cert_pem)
    return key_file


def info(directory: Path) -> str:
    cert = x509.load_pem_x509_certificate((directory / "mitmproxy-ca-cert.pem").read_bytes())
    fp = cert.fingerprint(hashes.SHA256()).hex(":").upper()
    return (f"Субъект:   {cert.subject.rfc4514_string()}\n"
            f"Действует: {cert.not_valid_before_utc:%d.%m.%Y} — {cert.not_valid_after_utc:%d.%m.%Y}\n"
            f"SHA-256:   {fp}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="safegate_control.pki", description="PKI шлюза SafeGate")
    ap.add_argument("command", choices=["init", "info"])
    ap.add_argument("--dir", type=Path, default=DEFAULT_DIR)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.command == "init":
            create_ca(a.dir, a.force)
            print(f"Создан корневой сертификат в {a.dir}")
        print(info(a.dir))
    except (FileExistsError, FileNotFoundError) as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        return 1
    return 0

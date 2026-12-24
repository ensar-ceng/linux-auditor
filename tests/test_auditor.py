"""auditor.py testleri. Çalıştırmak için: python3 -m pytest

tmp_path: pytest'in her test için verdiği boş, geçici klasör.
Gerçek sisteme dokunmadan sahte dosyalarla deneme yapmamızı sağlar.
"""
import os

import pytest

import auditor

# İzin bitleri Windows'ta farklı çalışır, testler sadece Linux/WSL içindir
pytestmark = pytest.mark.skipif(os.name == "nt", reason="Linux izinleri gerekir")


def make_file(folder, name, mode=0o644, content=""):
    """Verilen izinle bir test dosyası oluşturur, yolunu metin olarak döndürür."""
    path = folder / name
    path.write_text(content)
    path.chmod(mode)
    return str(path)


# --- Herkesin yazabildiği dosyalar ---

def test_777_file_is_world_writable(tmp_path):
    assert auditor.is_world_writable(make_file(tmp_path, "a.sh", 0o777)) is True


def test_600_file_is_not_world_writable(tmp_path):
    assert auditor.is_world_writable(make_file(tmp_path, "a.txt", 0o600)) is False


def test_missing_file_does_not_crash(tmp_path):
    missing = str(tmp_path / "yok.txt")
    assert auditor.is_world_writable(missing) is False
    assert auditor.is_suid(missing) is False


def test_symlink_to_dev_null_is_ignored(tmp_path):
    # İlk taramadaki 8 yanlış alarmın çoğu bu yüzdendi
    link = tmp_path / "servis.service"
    link.symlink_to("/dev/null")
    assert auditor.is_world_writable(str(link)) is False


# --- SUID ---

def test_suid_bit_is_detected(tmp_path):
    assert auditor.is_suid(make_file(tmp_path, "suid", 0o4755)) is True
    assert auditor.is_suid(make_file(tmp_path, "normal", 0o755)) is False


@pytest.mark.parametrize("path, expected", [
    ("/usr/bin/passwd", False),
    ("/usr/lib/openssh/ssh-keysign", False),
    ("/home/ensar/suid_test", True),
    ("/usr/bin-sahte/virus", True),     # sondaki / olmasaydı kaçardı
])
def test_unusual_location(path, expected):
    assert auditor.is_unusual_location(path) is expected


# --- Klasör tarama ---

def test_scan_separates_findings_and_enters_subfolders(tmp_path):
    sub = tmp_path / "alt"
    sub.mkdir()
    writable_file = make_file(tmp_path, "yazilabilir", 0o666)
    suid_file = make_file(sub, "suid", 0o4755)
    make_file(tmp_path, "normal", 0o644)

    writable, suid = auditor.scan(str(tmp_path))

    assert writable == [writable_file]
    assert suid == [suid_file]


def test_scan_skips_folders_in_skip_dirs(tmp_path, monkeypatch):
    skipped = tmp_path / "atla"
    skipped.mkdir()
    make_file(skipped, "a", 0o777)
    # monkeypatch: ayarı sadece bu test süresince değiştirir
    monkeypatch.setattr(auditor, "SKIP_DIRS", {str(skipped)})

    assert auditor.scan(str(tmp_path)) == ([], [])


# --- Gizli root hesapları ---

def test_hidden_root_is_found_but_real_root_is_not(tmp_path):
    path = make_file(tmp_path, "passwd", content=(
        "root:x:0:0:root:/root:/bin/bash\n"
        "ensar:x:1000:1000::/home/ensar:/bin/bash\n"
        "\n"
        "yazici:x:0:0::/home/yazici:/bin/bash\n"
    ))
    assert auditor.find_hidden_roots(path) == ["yazici"]


# --- SSH ayarları ---

def test_risky_ssh_setting_is_found(tmp_path):
    # "return None" hatasını yakalayan test
    path = make_file(tmp_path, "sshd", content="Port 22\nPermitRootLogin yes\n")
    assert auditor.find_ssh_issues(path) == ["permitrootlogin yes"]


def test_safe_ssh_settings_give_empty_list(tmp_path):
    path = make_file(tmp_path, "sshd", content=(
        "#PermitEmptyPasswords yes\n"
        "PasswordAuthentication no\n"
        "PermitRootLogin no # eskiden yes idi\n"
    ))
    assert auditor.find_ssh_issues(path) == []


def test_missing_ssh_config_returns_none(tmp_path):
    # None = "bakamadım", [] = "temiz"
    assert auditor.find_ssh_issues(str(tmp_path / "yok")) is None

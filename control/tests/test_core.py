from safegate_control.core.detector import Detector
from safegate_control.core.normalize import normalize
from safegate_control.masking.masker import mask

det = Detector()


def cats(text, d=det):
    return [f.rule_id for f in d.scan(text)]


def test_phone_kg_formats():
    assert cats("звоните +996 700 123 456") == ["phone_kg"]
    assert cats("мой номер 0555123456") == ["phone_kg"]


def test_inn_kg_valid_and_invalid():
    assert cats("ПИН 21505199012345") == ["inn_kg"]      # мужчина, 15.05.1990
    assert cats("число 23215199012345") == []             # 32-е число — не ПИН


def test_passport_and_card():
    assert cats("паспорт ID1234567") == ["passport_kg"]
    assert cats("карта 4111 1111 1111 1111") == ["card"]
    assert cats("номер 4111 1111 1111 1112") == []        # не проходит Луна


def test_secrets():
    assert cats("ключ sk-proj-abcdefghijklmnopqrstuvwx") == ["api_key_openai"]
    assert cats("passport AN1234567") == ["passport_kg"]
    assert cats("пароль от почты: Qwerty123!") == ["password"]
    found = det.scan("пароль: Qwerty123!")
    assert found[0].value == "Qwerty123!"


def test_evasion_spacing_and_zero_width():
    assert cats("0 7 0 0-1 2 3 4 5 6") == ["phone_kg"]
    assert cats("+996​700​123​456") == ["phone_kg"]
    assert cats("０７００１２３４５６") == ["phone_kg"]       # полноширинные цифры


def test_ip_not_glued():
    assert normalize("192.168.1.10").text == "192.168.1.10"
    assert cats("сервер 192.168.1.10") == ["ip_private"]


def test_dictionary():
    d = Detector(dictionary=["Проект Сапфир"])
    assert cats("отчёт по проекту: проект сапфир сдан", d) == ["corp_dictionary"]


def test_mask_and_restore_roundtrip():
    text = "Иванов, тел. +996 700 123 456, повтор +996 700 123 456, почта a@b.kg"
    res = mask(text, det.scan(text))
    assert "+996" not in res.text and "a@b.kg" not in res.text
    assert res.text.count("[ТЕЛЕФОН_1]") == 2
    answer = "Позвоните по [ТЕЛЕФОН_1] и напишите на [EMAIL_1]"
    assert res.restore(answer) == "Позвоните по +996 700 123 456 и напишите на a@b.kg"


def test_event_has_no_value():
    f = det.scan("тел 0555123456")[0]
    assert "value" not in f.to_event()


def test_clean_text():
    assert cats("Напиши стихотворение про горы Ала-Тоо в 2025 году") == []

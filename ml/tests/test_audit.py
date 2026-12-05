from ml.audit import parse_category


def test_benign():
    assert parse_category("Benign") == ("Benign", None, None, None)


def test_ransomware_hash_executable():
    t, fam, exe, run = parse_category("Ransomware-Maze-3cb9b3ebc391-3.raw")
    assert (t, fam, exe, run) == ("Ransomware", "Maze", "3cb9b3ebc391", 3)


def test_hash_starting_with_digit_and_family_with_digits():
    t, fam, exe, run = parse_category("Spyware-180solutions-0abc12-10.raw")
    assert (t, fam, exe, run) == ("Spyware", "180solutions", "0abc12", 10)


def test_unparseable():
    assert parse_category("garbage")[0] == "UNPARSED"

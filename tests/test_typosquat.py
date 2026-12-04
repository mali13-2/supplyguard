from supplyguard.typosquat import check_name, damerau_levenshtein, keyboard_typo, normalize, FALLBACK_POPULAR

POPULAR = [normalize(n) for n in FALLBACK_POPULAR]


def test_distance_basics():
    assert damerau_levenshtein("requests", "requests") == 0
    assert damerau_levenshtein("reqeusts", "requests") == 1   # swapped letters
    assert damerau_levenshtein("request", "requests") == 1    # missing letter
    assert damerau_levenshtein("numpyy", "numpy") == 1


def test_keyboard_typo():
    assert keyboard_typo("requesta", "requests")      # a is next to s
    assert not keyboard_typo("requestp", "requests")


def test_exact_popular_is_ok():
    assert not check_name("requests", POPULAR).is_suspicious
    assert not check_name("Requests", POPULAR).is_suspicious


def test_typosquats_flagged():
    for bad in ["reqeusts", "requestss", "nunpy", "panads", "python_dateutil2", "djang0"]:
        r = check_name(bad, POPULAR)
        assert r.is_suspicious, bad


def test_separator_trick():
    r = check_name("pythondateutil", POPULAR)
    assert r.is_suspicious and r.closest_popular == "python-dateutil"


def test_unrelated_name_ok():
    assert not check_name("my-totally-unique-tool", POPULAR).is_suspicious

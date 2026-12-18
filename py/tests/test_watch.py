import pytest

from ctwarden.watch import EXACT, LOOKALIKE, SUBDOMAIN, WILDCARD, LabelTrie, Watchlist


def kinds(wl, *names):
    return {(m.domain, m.name, m.kind, m.technique) for m in wl.match_names(names)}


def test_trie_relations():
    t = LabelTrie()
    t.insert("example.com", "A")
    t.insert("www.example.com", "B")
    assert set(t.find_all("example.com")) == {("A", "exact")}
    assert set(t.find_all("www.example.com")) == {("A", "below"), ("B", "exact")}
    assert set(t.find_all("a.b.example.com")) == {("A", "below")}
    assert set(t.find_all("*.example.com")) == {("A", "wild_below"), ("B", "wild_covers")}
    assert set(t.find_all("*.www.example.com")) == {("A", "wild_below"), ("B", "wild_below")}
    assert t.find_all("example.org") == []
    assert t.find_all("ample.com") == []
    t.remove("www.example.com", "B")
    assert set(t.find_all("www.example.com")) == {("A", "below")}


def test_watchlist_matches():
    wl = Watchlist()
    w = wl.add("Example.COM")
    assert w.domain == "example.com"
    assert kinds(wl, "example.com", "a.example.com", "*.example.com", "*.a.example.com") == {
        ("example.com", "example.com", EXACT, None),
        ("example.com", "a.example.com", SUBDOMAIN, None),
        ("example.com", "*.example.com", WILDCARD, None),
        ("example.com", "*.a.example.com", WILDCARD, None),
    }
    assert ("example.com", "examp1e.com", LOOKALIKE, "typo") in kinds(wl, "examp1e.com")


def test_no_subdomains():
    wl = Watchlist()
    wl.add("www.example.com", subdomains=False, lookalikes=False)
    assert {k[2] for k in kinds(wl, "www.example.com", "*.example.com")} == {EXACT, WILDCARD}
    assert kinds(wl, "a.www.example.com", "*.www.example.com", "examp1e.com") == set()


def test_remove_and_ids():
    wl = Watchlist()
    a = wl.add("a.example", watch_id=10)
    with pytest.raises(ValueError):
        wl.add("b.example", watch_id=10)
    with pytest.raises(ValueError):
        wl.add("*.example.com")
    assert wl.remove(a.id) == a
    assert wl.match_names(["a.example"]) == []
    assert wl.remove(999) is None


def test_watched_domains_never_lookalikes_of_each_other():
    wl = Watchlist()
    wl.add("google.com")
    wl.add("google.de", lookalikes=False)
    assert kinds(wl, "mail.google.de") == {("google.de", "mail.google.de", SUBDOMAIN, None)}

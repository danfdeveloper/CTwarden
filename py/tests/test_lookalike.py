from ctwarden.lookalike import (HOMOGLYPH, SUBDOMAIN_EMBED, TLD_SWAP, TYPO, WORD_ADDED, LookalikeIndex,
                                max_typo_distance)


def techniques(index, name):
    return {(h.target, h.technique) for h in index.query(name)}


def make():
    idx = LookalikeIndex()
    idx.build(["paypal.com", "uconn.edu", "x.com", "mail.google.com"])
    return idx


def test_each_technique():
    idx = make()
    assert techniques(idx, "paypal.net") == {("paypal.com", TLD_SWAP)}
    assert ("paypal.com", HOMOGLYPH) in techniques(idx, "xn--pypal-4ve.com")     # pаypal with Cyrillic а
    assert techniques(idx, "paypa1.com") >= {("paypal.com", TYPO), ("paypal.com", HOMOGLYPH)}
    assert ("paypal.com", TYPO) in techniques(idx, "papyal.com")                 # transposition
    assert ("paypal.com", TYPO) in techniques(idx, "paypall.org")                # insertion
    assert ("uconn.edu", TYPO) in techniques(idx, "ucon.edu")
    assert ("paypal.com", WORD_ADDED) in techniques(idx, "paypal-login.com")
    assert ("paypal.com", WORD_ADDED) in techniques(idx, "securepaypal.net")
    assert ("x.com", WORD_ADDED) in techniques(idx, "x-login.net")              # short label: whole words only
    assert ("x.com", WORD_ADDED) not in techniques(idx, "xbox.net")
    assert techniques(idx, "paypal.com.account-check.net") >= {("paypal.com", SUBDOMAIN_EMBED)}
    assert ("google.com", TLD_SWAP) in techniques(idx, "www.google.de")           # watch reduced to google.com


def test_not_lookalikes():
    idx = make()
    assert idx.query("www.paypal.com") == []      # same registrable domain
    assert idx.query("*.paypal.com") == []
    assert idx.query("example.org") == []
    assert ("uconn.edu", TYPO) not in techniques(idx, "unicorn.edu")   # distance 2 on a short label
    assert ("paypal.com", TYPO) not in techniques(idx, "paxyzl.com")


def test_distance_rule():
    assert max_typo_distance("paypal") == 1
    assert max_typo_distance("facebook") == 2
    idx = LookalikeIndex()
    idx.build(["facebook.com"])
    assert ("facebook.com", TYPO) in techniques(idx, "faceb00k.com")
    assert ("facebook.com", TYPO) not in techniques(idx, "fxcexoox.com")


def test_exclude():
    idx = LookalikeIndex()
    idx.build(["paypal.com"], exclude=["paypal.net"])
    assert idx.query("www.paypal.net") == []

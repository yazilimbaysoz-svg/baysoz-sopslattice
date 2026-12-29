"""Baysöz Labs <baysozlabs@proton.me> — shared adversarial fixtures."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from sopslattice.keys import bech32_encode, convertbits

AGE_LEGACY_VECTOR = "age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj"
AGE_IDENTITY_VECTOR = "AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX"
AGE_PQ_VECTOR = (
    "age1pq1x34nzsvr0rxjsgdn8zgyhfe8j7ceq5r9rdelkjuh3y235jzxshfg87pzf5zrqtzdxz95paef6caq5"
    "aapdmwjjqpjfdyxnzr2zampc3uxy0dg4z2n2gm9su72p0pc3u0jvev55l694v78snxg3yzvcl7yda0eyyt"
    "qj6a0ec477lnhcy5hzpz4zq3pxanve4cn62gqj3pjy5lqj9c6kyj4v2z8alktn8zh99970x79gjkv7522hv"
    "9kfz35zsnxhsx8wwtmu9cy3ftzjgwcp4sshn3llnylnpdsyz5jm72vefv4x5vfwytrefxg4wq3mv42wcrvkj"
    "742479zrxzpvp2p3e9fed9f0739vcu80r7ma28qfhnvlv4gfzel9q654dj3zmuvvz893azhxdvs9fxd0r7jz"
    "chzcfcs5mkyyjxhw0n2z6dvp9yn9qfdp29h0azxqyjw6v7fhyuzj7zel0uq6j9rd7wgrpz7mf5dnj43jwsg"
    "vrc8qcnhy7tu6dkdujuxzkp9xj43xe8h92ktre2a3u3s8mm5mrp9nr9pwkgtz4mdlq9hgn4fps4k57ff6wdd"
    "n2fy23t47sm20r8km8sd2pcyyafnet8f0dajsrlyjeah4n3mssr6aseevuuskdvq5lzguyvpgwpta742c6698"
    "vgutzqgny8usfg0w2he7kq5vyxjd0f9hqg8xk26y9e4th0gezq92q4cpp5p2y9hf5f2cje5l0c3sa3a2qxm"
    "m38pxxvhxh99yzmfz0zk7r2s64nnwjhkfgfr3gf8xnmppcgmaykvh5sh6g7vk9790rf8ws0axmr2t7z8aae5"
    "fq2029uvcn2ghgt4fu4wgwdc0k0cz52qkvwmuzj8p8k5jgf3xzk5zmrkavjekjrpeq408xz3zxazwkc6tyfm"
    "hayrkfpjhwtz5mp8j8guqe43k2q6m2kte03vrw27y3wmqyu5etmt9dnkwcnnpmu9gz9dekfhdevf42ucshph"
    "nrk38ra6hx8w5f8q5ru0xdhrjxmwqf6cused7zc5xvq43r0zscjglpwlptpwydhqw64xz7ptjdyeyzpq2zkx"
    "tmzg29gzjpvzva4d3l0cenn9xs297wf4y4ukwrunf57xj6pm7nvrkwvtrt8hwcmgv8x7ajw7258ugf9wvkmk"
    "4052ekg87tw5vnx8nq2swyzv77v8yqlwsenvamr0zssknwts8rrhfuwj7ykysnq9jxy0uv3kuyt22djszjdt"
    "vpz6d0s0kwh8ryynddzud92emeyvvyqktd0jtj7rvvg5gch25v8smlvny3kvn5gagyz475ze2y6q466xqmz2"
    "n3hs77lddeqyta2nch5k2u5yacuk9ywnwfdzvyejnucz724hj77hrrmakm7pr3kxsrxq22ejexlud9fy2kdq"
    "mkg5yncz7jm5wv2qjk5w5kvcpqsry2yqffh2la52dxfjkjq5rzhjzeyn6dupn0qwtyv7s4lwg3xdarsdlwe2"
    "y3tujy480y7z39q259fzx6jhd2j0f5hagqpcpees7hzc2yrk5cy788uk3s7qvp5cpepx24gvws3m2g433ex"
    "gwppnkjscec8qu4y9z9r7vccexjcjaen42245lmgmxmuavg9alej92322gvvyy2t6267v09ch64y0m53jff0"
    "vjj96s0ypk60hr3jw4myd6m5hpn3xjstx7tl2szhpr5qe8jj08ydjc4wy2rch2fhuy3pdfjax5awe9j99ly5"
    "hkntzz9fe5zatgjvzdd0kgtxs25njnajyf6ssekp7gelxquusn4pt25czh3scj68kq79wdn5tgm6yvm9nzav"
    "rg043x3msnygf8dweknw5jmqd0uvny6ttsn09508k0c55zfnegrm9efhxpfqdkmhh6gjtqmwze9pyyzk3tlh"
    "l53k2ykx3qheyty7saeq0d3fzv49zc0k"
)


def make_age_recipient(seed: int) -> str:
    """Create a structurally valid 32-byte X25519 age recipient for policy tests."""
    payload = seed.to_bytes(32, "little")
    return bech32_encode("age", convertbits(payload, 8, 5))


def make_pq_recipient(seed: int) -> str:
    """Create a structurally valid 1216-byte MLKEM768-X25519 age1pq recipient."""
    payload = seed.to_bytes(32, "little") * 38
    return bech32_encode("age1pq", convertbits(payload, 8, 5))


def make_enc(value: str = "ciphertext", value_type: str = "str") -> str:
    """Create a structurally valid SOPS ENC[AES256_GCM,...] envelope."""
    data = base64.b64encode(value.encode()).decode()
    iv = base64.b64encode(bytes(range(16))).decode()
    tag = base64.b64encode(bytes(range(16, 32))).decode()
    return f"ENC[AES256_GCM,data:{data},iv:{iv},tag:{tag},type:{value_type}]"


@pytest.fixture
def legacy_key() -> str:
    return AGE_LEGACY_VECTOR


@pytest.fixture
def pq_key() -> str:
    return AGE_PQ_VECTOR


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """Build a clean, PQ-compliant multi-team SOPS repository fixture."""
    pq1 = make_pq_recipient(1)
    pq2 = make_pq_recipient(2)
    pq3 = make_pq_recipient(3)
    pq4 = make_pq_recipient(4)
    (tmp_path / ".sops.yaml").write_text(
        "# Baysöz Labs <baysozlabs@proton.me>\n"
        "creation_rules:\n"
        r"  - path_regex: '^secrets[\\\\/]prod[\\\\/].*\.yaml$'" + "\n"
        "    key_groups:\n"
        f"      - age: [{pq1}, {pq2}]\n"
        f"      - age: [{pq3}]\n"
        f"      - age: [{pq4}]\n"
        "    shamir_threshold: 2\n"
        r"  - path_regex: '^secrets[\\\\/]staging[\\\\/].*\.yaml$'" + "\n"
        f"    age: {pq1}\n"
        "  - path_regex: \"\"\n"
        f"    age: {pq2}\n",
        encoding="utf-8",
    )
    prod = tmp_path / "secrets" / "prod"
    staging = tmp_path / "secrets" / "staging"
    prod.mkdir(parents=True)
    staging.mkdir(parents=True)
    (prod / "db.yaml").write_text(
        "# Baysöz Labs <baysozlabs@proton.me>\n"
        "db_password: " + make_enc("hunter2") + "\n"
        "sops:\n"
        "  key_groups:\n"
        "    - age:\n"
        f"        - recipient: {pq1}\n"
        f"          enc: {make_enc('share1')}\n"
        f"        - recipient: {pq2}\n"
        f"          enc: {make_enc('share2')}\n"
        "    - age:\n"
        f"        - recipient: {pq3}\n"
        f"          enc: {make_enc('share3')}\n"
        "    - age:\n"
        f"        - recipient: {pq4}\n"
        f"          enc: {make_enc('share4')}\n"
        "  lastmodified: '2026-12-29T00:00:00Z'\n"
        "  mac: " + make_enc("macdigest") + "\n"
        "  shamir_threshold: 2\n"
        "  version: 3.13.0\n",
        encoding="utf-8",
    )
    (staging / "api.yaml").write_text(
        "# Baysöz Labs <baysozlabs@proton.me>\n"
        "api_token: " + make_enc("token") + "\n"
        "public_name_unencrypted: staging\n"
        "sops:\n"
        "  age:\n"
        f"    - recipient: {pq1}\n"
        "      enc: " + make_enc("data-key") + "\n"
        "  lastmodified: '2026-12-29T00:00:00Z'\n"
        "  mac: " + make_enc("macdigest") + "\n"
        "  version: 3.13.0\n",
        encoding="utf-8",
    )
    return tmp_path

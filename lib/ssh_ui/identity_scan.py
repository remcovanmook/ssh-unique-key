"""Filesystem walk over ~/.ssh/unique_keys → plain dicts for the JSON API.

Read-only. Ports get_identities()/get_templates_list() from the pre-Phase-1
monolith with identical output shape (the SPA renders these directly).
"""
import base64
import binascii
import hashlib
import os
import struct

from . import HOST_DIR, TEMPLATE_DIR, UUID_DIR


def _parse_host_keys(path):
    keys = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except OSError:
        return keys
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        ktype, key_content = "unknown", ""
        for i, part in enumerate(parts):
            if part.startswith(("ssh-", "ecdsa-")):
                ktype = part
                if i + 1 < len(parts):
                    key_content = parts[i + 1]
                break
        clean_type = ktype.replace("ssh-", "").replace("ecdsa-sha2-", "")
        key_id = hashlib.sha256(line.encode("utf-8")).hexdigest()[:32]
        keys.append(
            {"type": clean_type, "full_type": ktype, "key": key_content, "id": key_id}
        )
    return keys


# The key ladder, strongest first — the same ranks as key_info in
# bin/_ssh-unique-key.inc.sh and the order ssh-user-rotate --upgrade follows
# (OpenSSH's own signature-algorithm preference since December 2026):
#   55 mldsa87-p384   50 mldsa44-ed25519 (post-quantum hybrids)
#   45 ecdsa P-384   40 ed25519   30 ecdsa P-256   28 ecdsa P-521
#   20 rsa >= 3072   10 rsa < 3072, 0 dsa (weak)   -1 hardware / unknown
def _rsa_bits(blob_b64):
    """Modulus size of an ssh-rsa public key blob, or 0 if unreadable."""
    try:
        blob = base64.b64decode(blob_b64, validate=True)
        fields = []
        off = 0
        for _ in range(3):                      # type, e, n
            (n,) = struct.unpack(">I", blob[off:off + 4])
            off += 4
            if n > len(blob) - off:
                return 0
            fields.append(blob[off:off + n])
            off += n
        modulus = fields[2].lstrip(b"\x00")
        return modulus and (len(modulus) - 1) * 8 + modulus[0].bit_length()
    except (binascii.Error, struct.error, ValueError):
        return 0


def key_strength(key_type, blob_b64=""):
    """(rank, strength) for a public key: strength is one of post-quantum,
    strong, weak, hardware, unknown."""
    if key_type == "ssh-mldsa87-p384":
        return 55, "post-quantum"
    if key_type == "ssh-mldsa44-ed25519":
        return 50, "post-quantum"
    if key_type == "ecdsa-sha2-nistp384":
        return 45, "strong"
    if key_type == "ssh-ed25519":
        return 40, "strong"
    if key_type == "ecdsa-sha2-nistp256":
        return 30, "strong"
    if key_type == "ecdsa-sha2-nistp521":
        return 28, "strong"
    if key_type == "ssh-rsa":
        return (20, "strong") if _rsa_bits(blob_b64) >= 3072 else (10, "weak")
    if key_type == "ssh-dss":
        return 0, "weak"
    if key_type.startswith("sk-"):
        return -1, "hardware"
    return -1, "unknown"


def _template_of(identity_link):
    """Template name if the identity private key is a symlink into templates/."""
    try:
        target = os.readlink(identity_link)
    except OSError:
        return None
    parts = target.split("/")
    if "templates" in parts and parts.index("templates") + 1 < len(parts):
        return parts[parts.index("templates") + 1]
    return None


def _scan_users(uuid_path):
    users = []
    for item in sorted(os.listdir(uuid_path)):
        item_path = os.path.join(uuid_path, item)
        if os.path.islink(item_path) or not os.path.isdir(item_path):
            continue
        user_keys = []
        pub_path = os.path.join(item_path, "identity.pub")
        template_name = _template_of(os.path.join(item_path, "identity"))
        if os.path.exists(pub_path):
            try:
                with open(pub_path, "r", encoding="utf-8") as f:
                    raw = f.read().strip()
                parts = raw.split()
                if parts:
                    clean = parts[0].replace("ssh-", "").replace("ecdsa-sha2-", "")
                    rank, strength = key_strength(parts[0], parts[1] if len(parts) > 1 else "")
                    user_keys.append({"type": clean, "content": raw,
                                      "rank": rank, "strength": strength})
            except OSError:
                pass
        users.append(
            {
                "name": item,
                "ssh_keys": user_keys,
                "is_template": template_name is not None,
                "template_name": template_name or "",
            }
        )
    return users


def get_identities():
    identities = {}
    if os.path.isdir(UUID_DIR):
        for uuid in os.listdir(UUID_DIR):
            uuid_path = os.path.join(UUID_DIR, uuid)
            if not os.path.isdir(uuid_path):
                continue
            identities[uuid] = {
                "uuid": uuid,
                "short_uuid": uuid[:8],
                "users": _scan_users(uuid_path),
                "aliases": [],
                "host_keys": _parse_host_keys(
                    os.path.join(uuid_path, "known_host_keys")
                ),
            }

    if os.path.isdir(HOST_DIR):
        for host in os.listdir(HOST_DIR):
            host_path = os.path.join(HOST_DIR, host)
            if not os.path.islink(host_path):
                continue
            try:
                target = os.readlink(host_path)
            except OSError:
                continue
            uuid = os.path.basename(os.path.abspath(os.path.join(HOST_DIR, target)))
            if uuid in identities:
                identities[uuid]["aliases"].append(host)

    results = list(identities.values())
    for ident in results:
        ident["aliases"].sort()
    results.sort(key=lambda x: x["aliases"][0] if x["aliases"] else x["uuid"])
    return results


def get_templates_list():
    templates = []
    if os.path.isdir(TEMPLATE_DIR):
        for item in os.listdir(TEMPLATE_DIR):
            item_path = os.path.join(TEMPLATE_DIR, item)
            if not os.path.isdir(item_path):
                continue
            keys = [
                f[len("id_"):-len(".pub")]
                for f in os.listdir(item_path)
                if f.startswith("id_") and f.endswith(".pub")
            ]
            tmpl = {"name": item, "keys": sorted(keys)}
            for meta, fname in (("type", ".type"), ("issuer", ".issuer")):
                meta_path = os.path.join(item_path, fname)
                if os.path.isfile(meta_path):
                    try:
                        with open(meta_path, "r", encoding="utf-8") as f:
                            tmpl[meta] = f.read().strip()
                    except OSError:
                        pass
            if any(k.endswith("_sk") for k in keys):
                tmpl["type"] = "sk"
            templates.append(tmpl)
    templates.sort(key=lambda x: x["name"])
    return templates

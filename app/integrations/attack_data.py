"""Compact index of MITRE ATT&CK Enterprise, derived from MITRE's official STIX data.

The packaged index pins one ATT&CK version, so that mapping works offline and
gives the same result everywhere. To move to a new version, download the bundle
listed at https://github.com/mitre-attack/attack-stix-data and run::

    python -m app.integrations.attack_data enterprise-attack-<version>.json
"""

import json
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from app.core.errors import InputError

INDEX_FILE = Path(__file__).parent / "attack_index.json"
_SOURCE = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack-{version}.json"
)


class Technique(BaseModel):
    id: str
    name: str
    tactics: list[str]
    deprecated: bool = False
    revoked: bool = False
    replaced_by: str | None = None

    @property
    def url(self) -> str:
        return f"https://attack.mitre.org/techniques/{self.id.replace('.', '/')}/"


class AttackIndex(BaseModel):
    version: str
    modified: str
    source: str
    copyright: str
    techniques: dict[str, Technique]

    def resolve(self, technique_id: str) -> Technique:
        """Current technique for an ID, following revocations to the replacement."""
        technique = self.techniques.get(technique_id.strip().upper())
        if technique is None:
            raise InputError(f"unknown ATT&CK technique in version {self.version}")
        if technique.revoked:
            if not technique.replaced_by:
                raise InputError(f"{technique.id} was revoked by MITRE without a replacement")
            return self.techniques[technique.replaced_by]
        return technique

    def display_name(self, technique: Technique) -> str:
        """``Parent: Sub-technique``, as MITRE writes it."""
        parent = self.techniques.get(technique.id.partition(".")[0])
        if "." in technique.id and parent:
            return f"{parent.name}: {technique.name}"
        return technique.name

    def search(self, text: str) -> list[Technique]:
        needle = text.strip().lower()
        return [
            t
            for t in self.techniques.values()
            if not t.revoked
            and not t.deprecated
            and (needle in self.display_name(t).lower() or t.id.lower().startswith(needle))
        ]


@lru_cache(maxsize=1)
def load_index() -> AttackIndex:
    return AttackIndex.model_validate_json(INDEX_FILE.read_text(encoding="utf-8"))


def build_index(bundle: dict[str, Any]) -> AttackIndex:
    """Reduce an official enterprise STIX bundle to what the mapper needs."""
    objects = bundle["objects"]
    collection = next(o for o in objects if o["type"] == "x-mitre-collection")
    statement = next(
        o["definition"]["statement"]
        for o in objects
        if o["type"] == "marking-definition" and "statement" in o.get("definition", {})
    )
    tactics = {o["x_mitre_shortname"]: o["name"] for o in objects if o["type"] == "x-mitre-tactic"}
    patterns = {o["id"]: o for o in objects if o["type"] == "attack-pattern"}

    def external_id(item: dict[str, Any]) -> str:
        return next(
            str(r["external_id"])
            for r in item["external_references"]
            if r["source_name"] == "mitre-attack"
        )

    successors = {
        o["source_ref"]: o["target_ref"]
        for o in objects
        if o["type"] == "relationship"
        and o["relationship_type"] == "revoked-by"
        and o["source_ref"] in patterns
    }

    def final(stix_id: str) -> str | None:
        seen = {stix_id}
        while patterns[stix_id].get("revoked"):
            stix_id = successors.get(stix_id, "")
            if stix_id not in patterns or stix_id in seen:
                return None
            seen.add(stix_id)
        return external_id(patterns[stix_id])

    techniques = []
    for stix_id, item in patterns.items():
        revoked = bool(item.get("revoked"))
        techniques.append(
            Technique(
                id=external_id(item),
                name=item["name"],
                tactics=[tactics[p["phase_name"]] for p in item.get("kill_chain_phases", [])],
                deprecated=bool(item.get("x_mitre_deprecated")),
                revoked=revoked,
                replaced_by=final(stix_id) if revoked else None,
            )
        )
    version = collection["x_mitre_version"]
    return AttackIndex(
        version=version,
        modified=collection["modified"][:10],
        source=_SOURCE.format(version=version),
        copyright=statement,
        techniques={t.id: t for t in sorted(techniques, key=lambda t: t.id)},
    )


if __name__ == "__main__":
    index = build_index(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    INDEX_FILE.write_text(
        json.dumps(index.model_dump(exclude_defaults=True), indent=0, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"ATT&CK {index.version}: {len(index.techniques)} techniques")
